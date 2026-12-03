//go:build linux && amd64 && cgo

package inert

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"time"

	"gosung/internal/clock"
)

type Heartbeat struct {
	Run      Run
	Sequence uint64
}

type WatchLimits struct {
	BootDeadline time.Duration
	WallDeadline time.Time
	Heartbeat    time.Duration
}

func validWatchLimits(limits WatchLimits) bool {
	return limits.BootDeadline > 0 && !limits.WallDeadline.IsZero() &&
		limits.Heartbeat > 0 && limits.Heartbeat <= time.Second
}

type StopReason string

const (
	SupervisorGone StopReason = "supervisor-channel-closed"
	HeartbeatLost  StopReason = "stale-heartbeat"
	InvalidUpdate  StopReason = "stale-or-invalid-generation"
	Deadline       StopReason = "immutable-deadline"
	WatchFailed    StopReason = "watchdog-failed"
)

// Watch consumes liveness only. It never issues, renews or restores a lease.
// The owner of the evidence calls the fixed scoped stop on every disposition.
func WatchOnce(ctx context.Context, dir *os.File, run Run, limits WatchLimits, input io.ReadCloser) StopReason {
	if dir == nil || !run.valid() {
		if input != nil {
			input.Close()
		}
		return WatchFailed
	}
	fd, err := syscall.Openat(int(dir.Fd()), "watch-"+run.ID+".armed",
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		if input != nil {
			input.Close()
		}
		return WatchFailed
	}
	marker := os.NewFile(uintptr(fd), "watchdog-arm")
	_, writeErr := marker.WriteString(run.Generation + "\n")
	if err := errors.Join(writeErr, marker.Sync(), marker.Close(), dir.Sync()); err != nil {
		if input != nil {
			input.Close()
		}
		return WatchFailed
	}
	return watch(ctx, run, limits, input)
}

func watch(ctx context.Context, run Run, limits WatchLimits, input io.ReadCloser) StopReason {
	if input == nil {
		return WatchFailed
	}
	defer input.Close()
	if !run.valid() || !validWatchLimits(limits) {
		return WatchFailed
	}
	now, err := (clock.Native{}).Observe()
	if err != nil {
		return WatchFailed
	}
	if now.BootAfter >= limits.BootDeadline || !now.Wall.Before(limits.WallDeadline) {
		return Deadline
	}
	deadline, err := clock.NewAlarm(limits.BootDeadline, limits.WallDeadline)
	if err != nil {
		return WatchFailed
	}
	defer deadline.Stop()
	heartbeat, err := clock.NewAlarm(now.BootBefore+limits.Heartbeat, now.Wall.Add(limits.Heartbeat))
	if err != nil {
		return WatchFailed
	}
	defer func() { heartbeat.Stop() }()
	done := make(chan struct{})
	defer close(done)
	type read struct {
		frame []byte
		err   error
	}
	updates := make(chan read)
	go func() {
		reader := bufio.NewReaderSize(input, 1024)
		for {
			data, err := reader.ReadSlice('\n')
			select {
			case updates <- read{bytes.Clone(data), err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var sequence uint64
	for {
		select {
		case <-ctx.Done():
			return WatchFailed
		case <-deadline.Done():
			return Deadline
		case <-heartbeat.Done():
			return HeartbeatLost
		case update := <-updates:
			if errors.Is(update.err, io.EOF) && len(update.frame) == 0 {
				return SupervisorGone
			}
			var message Heartbeat
			if update.err != nil || json.Unmarshal(update.frame, &message) != nil {
				return InvalidUpdate
			}
			canonical, _ := json.Marshal(message)
			if !bytes.Equal(append(canonical, '\n'), update.frame) || message.Run != run ||
				message.Sequence <= sequence {
				return InvalidUpdate
			}
			now, err := (clock.Native{}).Observe()
			if err != nil || now.BootID != run.Boot {
				return WatchFailed
			}
			if now.BootAfter >= limits.BootDeadline || !now.Wall.Before(limits.WallDeadline) {
				return Deadline
			}
			select {
			case <-heartbeat.Done():
				return HeartbeatLost
			default:
			}
			next, err := clock.NewAlarm(now.BootBefore+limits.Heartbeat, now.Wall.Add(limits.Heartbeat))
			if err != nil {
				return WatchFailed
			}
			heartbeat.Stop()
			heartbeat, sequence = next, message.Sequence
		}
	}
}

func Enforce(ctx context.Context, dir *os.File, run Run, limits WatchLimits, input io.ReadCloser, scope *Cgroup) (StopReason, error) {
	if scope == nil || scope.run != run {
		return WatchFailed, ErrUnverified
	}
	reason := WatchOnce(ctx, dir, run, limits, input)
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	return reason, scope.Terminate(cleanup, run)
}
