//go:build linux && cgo

// Package selkies implements the isolated Chrome experiment at the resource
// boundary. The authorization service has no dependency on this package.
package selkies

/*
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/socket.h>
#include <unistd.h>

// Create an IPv4 socket in the pinned network namespace. A failed restoration
// must never return a namespace-modified thread to the Go runtime.
static int socket_in_namespace(int original, int target) {
	if (setns(target, CLONE_NEWNET) < 0)
		return -1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int failure = errno;
	if (setns(original, CLONE_NEWNET) < 0)
		_exit(125);
	errno = failure;
	return fd;
}
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"gosung/internal/lease"
)

func groupPath(run, id string) (string, error) {
	if !lease.ValidToken(run) {
		return "", errors.New("invalid disposable run identifier")
	}
	if !validContainerID(id) {
		return "", errors.New("expected full Docker container ID")
	}
	return filepath.Join("/sys/fs/cgroup", (ChromeRun{ID: run}).WorkloadSlice(), "docker-"+id+".scope"), nil
}

func validContainerID(id string) bool {
	if len(id) != 64 {
		return false
	}
	raw, err := hex.DecodeString(id)
	return err == nil && hex.EncodeToString(raw) == id
}

// Kill verifies cgroup emptiness after requesting an atomic, recursive kernel
// kill. A vanished scope has already been reaped by the system manager.
func Kill(run, id string) error {
	path, err := groupPath(run, id)
	if err != nil {
		return err
	}
	err = waitEmpty(path, 3*time.Second)
	if err == nil {
		fmt.Fprintln(os.Stderr, "workload_empty=true")
	}
	return err
}

func waitEmpty(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(filepath.Join(path, "cgroup.events"))
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil
		case err != nil:
			return err
		case bytes.HasPrefix(data, []byte("populated 0\n")):
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("scoped workload did not become empty")
		}
		if err := os.WriteFile(filepath.Join(path, "cgroup.kill"), []byte("1"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type Backend struct {
	mu        sync.Mutex
	namespace *os.File
	group     string
}

// OpenBackend pins the network namespace of the inspected container PID and
// checks its cgroup membership through the same proc directory descriptor.
func OpenBackend(run, id string, pid int) (*Backend, error) {
	group, err := groupPath(run, id)
	if err != nil || pid <= 1 {
		return nil, errors.New("invalid scoped workload identity")
	}
	proc, err := os.Open("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return nil, err
	}
	defer proc.Close()
	member, err := syscall.Openat(int(proc.Fd()), "cgroup", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	membership := os.NewFile(uintptr(member), "cgroup")
	data, err := io.ReadAll(io.LimitReader(membership, 1024))
	membership.Close()
	if err != nil || string(data) != "0::"+group[len("/sys/fs/cgroup"):]+"\n" {
		return nil, errors.New("container PID is outside the dedicated cgroup")
	}
	fd, err := syscall.Openat(int(proc.Fd()), "ns/net", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ns := os.NewFile(uintptr(fd), "container netns")
	inside, err := ns.Stat()
	host, hostErr := os.Stat("/proc/self/ns/net")
	if err != nil || hostErr != nil || os.SameFile(inside, host) {
		ns.Close()
		return nil, errors.New("container must have a private network namespace")
	}
	backend := &Backend{namespace: ns, group: group}
	if !backend.Populated() {
		backend.Close()
		return nil, errors.New("container cgroup is empty")
	}
	kill, err := os.OpenFile(filepath.Join(group, "cgroup.kill"), os.O_WRONLY, 0)
	if err != nil {
		backend.Close()
		return nil, fmt.Errorf("open scoped kernel kill: %w", err)
	}
	kill.Close()
	return backend, nil
}

func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.namespace.Close()
}

func (b *Backend) Populated() bool {
	data, err := os.ReadFile(filepath.Join(b.group, "cgroup.events"))
	return err == nil && bytes.HasPrefix(data, []byte("populated 1\n"))
}

func (b *Backend) Dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Only this thread enters the container network namespace. The socket
	// continues to belong to that namespace after the thread is restored.
	runtime.LockOSThread()
	original, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	b.mu.Lock()
	fd, failure := C.socket_in_namespace(C.int(original.Fd()), C.int(b.namespace.Fd()))
	b.mu.Unlock()
	original.Close()
	runtime.UnlockOSThread()
	if fd < 0 {
		return nil, failure
	}
	file := os.NewFile(uintptr(fd), "selkies loopback")
	defer file.Close()
	err = syscall.Connect(int(fd), &syscall.SockaddrInet4{Port: 3000, Addr: [4]byte{127, 0, 0, 1}})
	if err != nil && !errors.Is(err, syscall.EINPROGRESS) {
		return nil, err
	}
	// For an in-progress connect, wait only on the origin request's context.
	// A zero-byte poll is insufficient to detect SO_ERROR after completion.
	if err != nil {
		if err := waitConnected(ctx, int(fd)); err != nil {
			return nil, err
		}
	}
	return net.FileConn(file)
}

func waitConnected(ctx context.Context, fd int) error {
	if fd < 0 || fd >= len(syscall.FdSet{}.Bits)*64 {
		return errors.New("backend socket outside select range")
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	if when, ok := ctx.Deadline(); ok && when.Before(deadline) {
		deadline = when
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		var writable syscall.FdSet
		writable.Bits[fd/64] |= 1 << (fd % 64)
		timeout := syscall.NsecToTimeval(remaining.Nanoseconds())
		n, err := syscall.Select(fd+1, nil, &writable, nil, &timeout)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return context.DeadlineExceeded
		}
		problem, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
		if err != nil {
			return err
		}
		if problem != 0 {
			return syscall.Errno(problem)
		}
		return nil
	}
}
