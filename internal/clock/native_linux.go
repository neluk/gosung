//go:build linux && cgo

package clock

/*
#include <stdint.h>
#include <time.h>
#include <sys/timex.h>

static int gosung_synchronized(void) {
	struct timex state = {0};
	int result = adjtimex(&state);
	if (result < 0)
		return -1;
	// Wait through leap handling, clock errors and unsynchronized holdover.
	return result == TIME_OK && !(state.status & (STA_UNSYNC | STA_CLOCKERR));
}

// Capture the bracket in one cgo call. The middle read has no Go monotonic
// component and CLOCK_BOOTTIME includes time spent suspended.
static int gosung_sample(int64_t out[6]) {
	struct timespec before, wall, after;
	if (clock_gettime(CLOCK_BOOTTIME, &before) ||
	    clock_gettime(CLOCK_REALTIME, &wall) ||
	    clock_gettime(CLOCK_BOOTTIME, &after)) {
		return -1;
	}
	out[0] = before.tv_sec;
	out[1] = before.tv_nsec;
	out[2] = wall.tv_sec;
	out[3] = wall.tv_nsec;
	out[4] = after.tv_sec;
	out[5] = after.tv_nsec;
	return 0;
}
*/
import "C"

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

// Native observes the local Linux kernel clocks and boot identifier.
type Native struct{}

func (Native) BootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", fmt.Errorf("read kernel boot identifier: %w", err)
	}
	id := strings.TrimSuffix(string(data), "\n")
	if !ValidBootID(id) {
		return "", ErrInvalidBootID
	}

	return id, nil
}

func (Native) Synchronized() (bool, error) {
	result, err := C.gosung_synchronized()
	if result < 0 {
		return false, fmt.Errorf("read kernel synchronization state: %w", err)
	}
	return result == 1, nil
}

func (n Native) Observe() (Observation, error) {
	id, err := n.BootID()
	if err != nil {
		return Observation{}, err
	}

	// Retry an overlong bracket if the process was preempted or the host slept
	// during sampling. Clock-source errors and malformed readings fail closed.
	for range 3 {
		var values [6]C.int64_t
		if result, err := C.gosung_sample(&values[0]); result != 0 {
			return Observation{}, fmt.Errorf("read kernel clocks: %w", err)
		}
		before, okBefore := bootDuration(int64(values[0]), int64(values[1]))
		after, okAfter := bootDuration(int64(values[4]), int64(values[5]))
		if !okBefore || !okAfter || after < before ||
			values[3] < 0 || values[3] >= C.int64_t(time.Second) {
			return Observation{}, fmt.Errorf("invalid kernel clock reading")
		}
		if after-before > MaxSampleSpan {
			continue
		}
		o := Observation{
			Wall:   time.Unix(int64(values[2]), int64(values[3])).UTC(),
			BootID: id, BootBefore: before, BootAfter: after,
		}
		return o, o.Validate()
	}
	return Observation{}, fmt.Errorf("kernel clock sample exceeded latency bound")
}

func bootDuration(seconds, nanos int64) (time.Duration, bool) {
	if seconds < 0 || nanos < 0 || nanos >= int64(time.Second) ||
		seconds > (math.MaxInt64-nanos)/int64(time.Second) {
		return 0, false
	}
	return time.Duration(seconds*int64(time.Second) + nanos), true
}
