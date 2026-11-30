//go:build linux && cgo

package clock

import (
	"math"
	"testing"
	"time"
)

func TestNativeObservation(t *testing.T) {
	var source Native
	first, err := source.Observe()
	if err != nil {
		t.Fatal(err)
	}
	next, err := source.Observe()
	if err != nil {
		t.Fatal(err)
	}
	if first.Validate() != nil || next.Validate() != nil ||
		first.BootID != next.BootID || next.BootBefore < first.BootAfter {
		t.Fatal("kernel clock observations were inconsistent")
	}
}

func TestBootDuration(t *testing.T) {
	seconds, nanos := int64(math.MaxInt64)/int64(time.Second), int64(math.MaxInt64)%int64(time.Second)
	if got, ok := bootDuration(seconds, nanos); !ok || got != math.MaxInt64 {
		t.Fatal("maximum duration failed")
	}
	if _, ok := bootDuration(seconds, nanos+1); ok {
		t.Fatal("overflowing duration accepted")
	}
	if _, ok := bootDuration(-1, 0); ok {
		t.Fatal("negative seconds accepted")
	}
	if _, ok := bootDuration(0, -1); ok {
		t.Fatal("negative nanoseconds accepted")
	}
	if _, ok := bootDuration(0, int64(time.Second)); ok {
		t.Fatal("out-of-range nanoseconds accepted")
	}
}
