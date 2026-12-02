package lifecycle

import (
	"context"
	"errors"
	"time"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

var errBootTimePending = errors.New("waiting for trusted boot time")

// Keep a conservative startup buffer around calendar transitions. It is
// separate from the existing inclusive deviation tolerance.
const bootCalendarMargin = 7 * time.Second

type bootRecovery struct {
	sync      clock.BootSynchronizer
	target    string
	reference *clock.BootReference
}

// OpenServiceWithBootRecovery starts an existing service with a trusted
// cross-boot time authority and the same independent workload proof required
// for interruption recovery. No authorization surface is published while
// waiting. Cancellation releases ownership without certifying shutdown.
func OpenServiceWithBootRecovery(ctx context.Context, path string, p policy.Policy, source clock.Source,
	synchronizer clock.BootSynchronizer, verifier InterruptionVerifier,
) (*Service, error) {
	if ctx == nil || synchronizer == nil {
		return nil, ErrInvalidInput
	}
	s, err := prepareService(path, p, source, false)
	if err != nil {
		return nil, err
	}
	err = s.startBootRecovery(ctx, synchronizer, verifier)
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return nil, errors.Join(err, s.Close())
	}
	return s, err
}

func (s *Service) startBootRecovery(ctx context.Context, synchronizer clock.BootSynchronizer,
	verifier InterruptionVerifier,
) error {
	boot := &bootRecovery{sync: synchronizer}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.startRecoveryAttempt(ctx, verifier, boot); err != errBootTimePending {
			return err
		}
		if err := boot.wait(ctx); err != nil {
			return err
		}
	}
}

// While waiting, make only readiness probes. Classify evidence and sample
// the actual clock under the next durable startup intent.
func (b *bootRecovery) wait(ctx context.Context) error {
	for delay := time.Second; ; delay = min(2*delay, 10*time.Second) {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if b.target == "" {
			if _, err := b.sync.BootID(); err == nil || errors.Is(err, clock.ErrInvalidBootID) {
				return nil
			}
			continue
		}
		if ok, err := b.sync.Synchronized(); err != nil || !ok {
			continue
		}
		reference, err := b.sync.Reference(ctx, b.target)
		if err == nil {
			b.reference = &reference
			return nil
		}
	}
}

func (b *bootRecovery) check(p policy.Policy, previousBoot string) bootClockCheck {
	return func(state clockState, sample clock.Observation) (faultReason, error) {
		reference := b.reference
		if previousBoot == b.target || state.baseline.BootID != previousBoot ||
			reference.BootID != b.target || sample.BootID != b.target {
			return faultBoot, nil
		}
		if ok, err := b.sync.Synchronized(); err != nil || !ok {
			return "", errBootTimePending
		}
		if !clock.ValidWall(reference.Wall) || reference.Elapsed < 0 || sample.Midpoint() < reference.Elapsed {
			return faultSample, nil
		}
		wall := reference.Wall.Add(sample.Midpoint() - reference.Elapsed)
		if !clock.ValidWall(wall) || sample.Wall.Before(wall.Add(-clockTolerance)) ||
			sample.Wall.After(wall.Add(clockTolerance)) ||
			sample.Wall.Before(state.wallHigh.Add(-clockTolerance)) ||
			wall.Before(state.wallHigh.Add(-clockTolerance)) {
			return faultDrift, nil
		}
		early, late := wall.Add(-bootCalendarMargin), wall.Add(bootCalendarMargin)
		day, err := p.CalendarDay(early)
		if err != nil {
			return "", err
		}
		lastDay, err := p.CalendarDay(late)
		if err != nil {
			return "", err
		}
		cutoff, err := p.DailyCutoff(early)
		if err != nil {
			return "", err
		}
		if day != lastDay || early.Before(cutoff) != late.Before(cutoff) {
			return "", errBootTimePending
		}
		return "", nil
	}
}
