// Package clock defines trusted clock observations for the lifecycle.
package clock

import (
	"errors"
	"time"
)

// MaxSampleSpan bounds scheduling and suspend uncertainty in a single sample.
const MaxSampleSpan = time.Millisecond

// Observation brackets a realtime reading with two readings of elapsed time
// since boot, including suspension. Synthetic clocks may use a zero-width bracket.
type Observation struct {
	Wall       time.Time
	BootID     string
	BootBefore time.Duration
	BootAfter  time.Duration
}

// Source is a trusted in-process dependency. Observe must not call the store.
type Source interface {
	Observe() (Observation, error)
}

// ValidWall bounds calendar arithmetic and rejects missing timestamps.
func ValidWall(wall time.Time) bool {
	year := wall.UTC().Year()
	return !wall.IsZero() && year >= 1 && year <= 9999
}

// ValidBootID checks the canonical Linux UUID representation.
func ValidBootID(id string) bool {
	if len(id) != 36 || id == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i, c := range id {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// Validate rejects malformed and overly wide clock observations.
func (o Observation) Validate() error {
	if !ValidWall(o.Wall) || !ValidBootID(o.BootID) ||
		o.BootBefore < 0 || o.BootAfter < o.BootBefore ||
		o.BootAfter-o.BootBefore > MaxSampleSpan {
		return errors.New("invalid clock observation")
	}
	return nil
}

// Midpoint estimates the elapsed reading at the realtime sample.
func (o Observation) Midpoint() time.Duration {
	return o.BootBefore + (o.BootAfter-o.BootBefore)/2
}
