//go:build linux && cgo

package clock

/*
#include <errno.h>
#include <stdint.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

static int gosung_alarm(int realtime, int64_t sec, int64_t nsec) {
	int fd = timerfd_create(realtime ? CLOCK_REALTIME : CLOCK_BOOTTIME,
		TFD_CLOEXEC | TFD_NONBLOCK);
	if (fd < 0) {
		return -1;
	}
	struct itimerspec setting = {0};
	setting.it_value.tv_sec = sec;
	setting.it_value.tv_nsec = nsec;
	int flags = TFD_TIMER_ABSTIME | (realtime ? TFD_TIMER_CANCEL_ON_SET : 0);
	if (timerfd_settime(fd, flags, &setting, 0) < 0) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Alarm expires on the first Linux timer event or read failure. The elapsed
// timer includes suspend. A wall timer also fires on a discontinuous clock set.
type Alarm struct {
	files []*os.File
	once  sync.Once
	done  chan struct{}
}

func NewAlarm(boot time.Duration, wall time.Time) (*Alarm, error) {
	if boot <= 0 || (!wall.IsZero() && wall.Unix() < 0) {
		return nil, errors.New("invalid absolute alarm deadline")
	}
	elapsed, err := timerFile(false, int64(boot/time.Second), int64(boot%time.Second))
	if err != nil {
		return nil, err
	}
	a := &Alarm{files: []*os.File{elapsed}, done: make(chan struct{})}
	if !wall.IsZero() {
		realtime, err := timerFile(true, wall.Unix(), int64(wall.Nanosecond()))
		if err != nil {
			_ = elapsed.Close()
			return nil, err
		}
		a.files = append(a.files, realtime)
	}
	for _, file := range a.files {
		go func() {
			var expirations [8]byte
			_, _ = file.Read(expirations[:])
			a.once.Do(func() { close(a.done) })
		}()
	}
	return a, nil
}

func timerFile(realtime bool, seconds, nanos int64) (*os.File, error) {
	var wall C.int
	if realtime {
		wall = 1
	}
	fd, err := C.gosung_alarm(wall, C.int64_t(seconds), C.int64_t(nanos))
	if fd < 0 {
		return nil, fmt.Errorf("arm Linux timerfd: %w", err)
	}
	return os.NewFile(uintptr(fd), "gosung-timer"), nil
}

func (a *Alarm) Done() <-chan struct{} { return a.done }

func (a *Alarm) Stop() {
	for _, file := range a.files {
		_ = file.Close()
	}
}
