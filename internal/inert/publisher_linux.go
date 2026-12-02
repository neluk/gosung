//go:build linux && amd64

package inert

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// PublisherWitness binds a live enrolled publisher and its unique pipe before
// the writer is delivered. Process exit alone does not prove writer closure.
type PublisherWitness struct {
	run             Run
	process, reader *os.File
}

func ObservePublisher(run Run, handle *os.File, expected Process, reader *os.File, pipe Identity) (*PublisherWitness, error) {
	if !run.valid() || reader == nil {
		return nil, ErrUnverified
	}
	p, err := ObserveProcess(handle)
	if err != nil || p != expected {
		return nil, ErrUnverified
	}
	var st syscall.Stat_t
	fd := reader.Fd()
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
	if err != nil || errno != 0 || flags&syscall.O_ACCMODE != syscall.O_RDONLY ||
		!strings.HasPrefix(link, "pipe:[") || syscall.Fstat(int(fd), &st) != nil ||
		st.Mode&syscall.S_IFMT != syscall.S_IFIFO || identity(st) != pipe {
		return nil, ErrUnverified
	}
	process, err := dup(handle)
	if err != nil {
		return nil, err
	}
	copy, err := dup(reader)
	if err != nil {
		process.Close()
		return nil, err
	}
	return &PublisherWitness{run, process, copy}, nil
}

func (p *PublisherWitness) closed() bool {
	exited, procErr := pollExit(p.process)
	mask, pipeErr := pollEvents(p.reader, 0)
	const pollHangup = 16
	return procErr == nil && pipeErr == nil && exited && mask&pollHangup != 0
}

func (p *PublisherWitness) Close() error {
	return errors.Join(p.process.Close(), p.reader.Close())
}
