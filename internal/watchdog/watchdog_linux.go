//go:build linux && cgo

// Package watchdog runs a local lease client and the independent resource gate.
package watchdog

import (
	"context"
	"errors"
	"math"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

type Requester interface {
	RequestLease(context.Context, lease.Request) (lease.Grant, error)
}

// Enforcement publishes a verified permit without blocking. Close revokes the
// local authorization channel. The independent resource gate owns expiry even
// when the watchdog is unable to call Close.
type Enforcement interface {
	Authorize(lease.Permit) error
	Close() error
}

type alarm interface {
	Done() <-chan struct{}
	Stop()
}

type alarmAt func(time.Duration, time.Time) (alarm, error)

func nativeAlarm(boot time.Duration, wall time.Time) (alarm, error) {
	return clock.NewAlarm(boot, wall)
}

type Config struct {
	Scope                              lease.Scope
	WatchdogUID                        uint32
	RunID, Generation, Session, BootID string
}

func (c Config) valid() bool {
	return c.WatchdogUID != 0 && c.WatchdogUID != ^uint32(0) && c.Scope.Valid() &&
		(c.RunID == "" && c.Generation == "" && c.Session == "" && c.BootID == "" ||
			lease.ValidToken(c.RunID) && lease.ValidToken(c.Generation) && lease.ValidToken(c.Session) && clock.ValidBootID(c.BootID))
}

func Run(ctx context.Context, config Config, requester Requester, enforcement Enforcement) error {
	return run(ctx, config, requester, enforcement, clock.Native{}, nativeAlarm)
}

func (c Config) matches(p lease.Permit) bool {
	return p.RunID == c.RunID && (c.RunID == "" ||
		p.Generation == c.Generation && p.Session == c.Session && p.BootID == c.BootID)
}

type attempt struct {
	grant lease.Grant
	err   error
}

func run(ctx context.Context, config Config, requester Requester, enforcement Enforcement,
	source clock.Source, at alarmAt,
) (err error) {
	if enforcement == nil {
		return lease.ErrInvalid
	}
	defer func() { err = errors.Join(err, enforcement.Close()) }()
	if !config.valid() || requester == nil {
		return lease.ErrInvalid
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	observations := observer{source: source}

	var current lease.Permit
	var expiry, renewal alarm
	defer func() {
		stop(expiry)
		stop(renewal)
	}()
	var results <-chan attempt
	var before clock.Observation
	var request lease.Request
	interval := lease.MaxRenewal

	requestLease := func() error {
		now, err := observations.observe()
		if err != nil {
			return err
		}
		if current.Generation != "" && (triggered(expiry) || !current.Live(config.Scope, config.WatchdogUID, now)) {
			return lease.ErrExpired
		}
		before = now
		request = lease.Request{
			Scope: config.Scope, Nonce: lease.NewToken(),
			Generation: current.Generation, Session: current.Session,
		}
		if config.RunID != "" {
			request.RunID, request.Generation, request.Session = config.RunID, config.Generation, config.Session
		}
		result := make(chan attempt, 1)
		results = result
		go func(pinned lease.Request, timeout time.Duration) {
			requestCtx, stop := context.WithTimeout(ctx, timeout)
			defer stop()
			grant, err := requester.RequestLease(requestCtx, pinned)
			result <- attempt{grant: grant, err: err}
		}(request, interval)
		return nil
	}
	if err := requestLease(); err != nil {
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done(expiry):
			return lease.ErrExpired
		case <-done(renewal):
			stop(renewal)
			renewal = nil
			if err := requestLease(); err != nil {
				return err
			}
		case result := <-results:
			results = nil
			now, err := observations.observe()
			if err != nil {
				return err
			}
			if current.Generation != "" && (triggered(expiry) || !current.Live(config.Scope, config.WatchdogUID, now)) {
				return lease.ErrExpired
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			switch {
			case result.err == nil:
				permit, err := lease.Accept(request, result.grant, config.WatchdogUID, before, now)
				if err != nil {
					return err
				}
				if !config.matches(permit) || current.Generation != "" && !permit.Follows(current) {
					return lease.ErrInvalid
				}
				stop(expiry)
				expiry, err = at(permit.Deadline(), permit.WallEnd)
				if err != nil {
					return err
				}
				if err := enforcement.Authorize(permit); err != nil {
					return err
				}
				current, interval = permit, permit.Renewal
			case errors.Is(result.err, lease.ErrDenied), errors.Is(result.err, lease.ErrInvalid):
				return result.err
			}
			// Transport failure leaves the prior permit and its alarm intact.
			if before.BootBefore > time.Duration(math.MaxInt64)-interval {
				return lease.ErrInvalid
			}
			next := before.BootBefore + interval
			if current.Generation == "" || next < current.Deadline() {
				renewal, err = at(next, time.Time{})
				if err != nil {
					return err
				}
			}
		}
	}
}

func stop(a alarm) {
	if a != nil {
		a.Stop()
	}
}

func done(a alarm) <-chan struct{} {
	if a == nil {
		return nil
	}
	return a.Done()
}

// The independent processes also detect an invalid observation, reordered
// elapsed samples or cumulative wall deviation, even between daemon replies.
type observer struct {
	source             clock.Source
	baseline, previous clock.Observation
}

func (o *observer) observe() (clock.Observation, error) {
	current, err := o.source.Observe()
	if err != nil || current.Validate() != nil {
		return clock.Observation{}, errors.Join(lease.ErrInvalid, err)
	}
	if o.baseline.BootID == "" {
		o.baseline = current
	} else {
		if current.BootID != o.baseline.BootID || current.BootBefore < o.previous.BootAfter ||
			(current.BootBefore == current.BootAfter && o.previous.BootBefore == o.previous.BootAfter &&
				current.BootBefore == o.previous.BootBefore && !current.Wall.Equal(o.previous.Wall)) {
			return clock.Observation{}, lease.ErrInvalid
		}
		predicted := o.baseline.Wall.Add(current.Midpoint() - o.baseline.Midpoint())
		const tolerance = 2 * time.Second
		if !clock.ValidWall(predicted) || current.Wall.Before(predicted.Add(-tolerance)) ||
			current.Wall.After(predicted.Add(tolerance)) {
			return clock.Observation{}, lease.ErrInvalid
		}
	}
	o.previous = current
	return current, nil
}

func triggered(a alarm) bool {
	select {
	case <-done(a):
		return true
	default:
		return false
	}
}
