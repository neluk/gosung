package clock

import (
	"context"
	"errors"
	"time"
)

// ErrInvalidBootID identifies available but malformed kernel boot provenance.
var ErrInvalidBootID = errors.New("invalid kernel boot identifier")

// BootReference correlates trusted synchronized wall time with elapsed time
// in one boot. It is supplied by trusted hosting code, never over member IPC.
type BootReference struct {
	BootID  string
	Wall    time.Time
	Elapsed time.Duration
}

// BootSynchronizer supplies independent operating-system evidence. Reference
// and Synchronized may be temporarily unavailable. Synchronized alone cannot
// establish cross-boot time or justify moving the policy calendar.
type BootSynchronizer interface {
	BootID() (string, error)
	Reference(context.Context, string) (BootReference, error)
	Synchronized() (bool, error)
}
