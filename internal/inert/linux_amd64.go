//go:build linux && amd64

package inert

import (
	"os"
	"syscall"
	"unsafe"
)

// The frozen syscall package does not define these Linux/AMD64 numbers.
const (
	sysOpenat2     = 437
	oPath          = 0x200000
	resolveNoMount = 0x01
	resolveNoLinks = 0x04
	resolveBeneath = 0x08
)

func openAt(parent *os.File, name string, flags int, sameMount bool) (*os.File, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	how := [3]uint64{uint64(flags | syscall.O_CLOEXEC), 0, resolveBeneath | resolveNoLinks}
	if sameMount {
		how[2] |= resolveNoMount
	}
	fd, _, errno := syscall.Syscall6(sysOpenat2, parent.Fd(), uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(fd, name), nil
}

func pollEvents(f *os.File, events int16) (int16, error) {
	poll := struct {
		fd               int32
		events, returned int16
	}{fd: int32(f.Fd()), events: events}
	for {
		_, _, errno := syscall.Syscall(syscall.SYS_POLL, uintptr(unsafe.Pointer(&poll)), 1, 0)
		switch {
		case errno == syscall.EINTR:
			continue
		case errno != 0:
			return 0, errno
		case poll.returned&^(1|16) != 0:
			return 0, ErrUnverified
		default:
			return poll.returned, nil
		}
	}
}

func pollExit(f *os.File) (bool, error) {
	mask, err := pollEvents(f, 1)
	return mask != 0, err
}
