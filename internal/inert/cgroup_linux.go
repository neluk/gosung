//go:build linux && amd64

package inert

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

const cgroupV2 = 0x63677270

type Cgroup struct {
	dir          *os.File
	pin          Identity
	run          Run
	watchdog     bool
	managerOwned bool
}

// OpenRunCgroup opens an existing run leaf relative to an independently
// provisioned and pinned delegation. Use a distinct leaf for each role.
func OpenRunCgroup(parent *os.File, parentPin, leafPin Identity, run Run, watchdog bool) (*Cgroup, error) {
	if !run.valid() || verifyCgroup(parent, parentPin) != nil || parentPin == leafPin {
		return nil, ErrUnverified
	}
	name := "run-" + run.ID
	if watchdog {
		name = "watch-" + run.ID
	}
	scope, err := openCgroup(parent, name, leafPin, run)
	if err != nil {
		return nil, err
	}
	scope.watchdog = watchdog
	return scope, nil
}

// OpenManagerCgroup takes the independently recorded identities of the slice
// and invocation's leaf. Walk from the kernel mount; a matching basename in
// another slice cannot authorize a stop or provide quiescence evidence.
func OpenManagerCgroup(slicePin, leafPin Identity, run Run, watchdog bool) (*Cgroup, error) {
	if !run.valid() || slicePin == leafPin {
		return nil, ErrUnverified
	}
	mount, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		return nil, err
	}
	defer mount.Close()
	slice, err := openAt(mount, "system.slice/system-gosung2b2c1.slice", syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		return nil, err
	}
	defer slice.Close()
	if err := verifyCgroup(slice, slicePin); err != nil {
		return nil, err
	}
	name := "gosung2b2c1-chrome.service"
	if watchdog {
		name = "gosung2b2c1-watchdog.service"
	}
	group, err := openCgroup(slice, name, leafPin, run)
	if err != nil {
		return nil, err
	}
	group.watchdog = watchdog
	group.managerOwned = true
	return group, nil
}

func openCgroup(parent *os.File, name string, pin Identity, run Run) (*Cgroup, error) {
	dir, err := openAt(parent, name, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		return nil, err
	}
	if err := verifyCgroup(dir, pin); err != nil {
		dir.Close()
		return nil, err
	}
	return &Cgroup{dir: dir, pin: pin, run: run}, nil
}

func verifyCgroup(file *os.File, pin Identity) error {
	id, err := fileIdentity(file)
	if err != nil || id != pin || pin.Inode == 0 {
		return ErrUnverified
	}
	var st syscall.Statfs_t
	if syscall.Fstatfs(int(file.Fd()), &st) != nil || st.Type != cgroupV2 {
		return ErrUnverified
	}
	return nil
}

func (g *Cgroup) Close() error { return g.dir.Close() }

func (g *Cgroup) control(name string, flags int) (*os.File, error) {
	if !g.run.valid() || verifyCgroup(g.dir, g.pin) != nil {
		return nil, ErrUnverified
	}
	// openat2 rejects O_NONBLOCK on metadata-only O_PATH opens.
	if flags&oPath == 0 {
		flags |= syscall.O_NONBLOCK
	}
	f, err := openAt(g.dir, name, flags, true)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, ErrUnverified
	}
	return f, nil
}

func (g *Cgroup) Empty() (bool, error) {
	f, err := g.control("cgroup.events", syscall.O_RDONLY)
	if err != nil {
		return false, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return false, err
	}
	return population(b)
}

func population(data []byte) (bool, error) {
	if len(data) > 4096 || !strings.HasSuffix(string(data), "\n") {
		return false, ErrUnverified
	}
	seen, empty := false, false
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		name, value, ok := strings.Cut(line, " ")
		if !ok {
			return false, ErrUnverified
		}
		if name != "populated" {
			continue
		}
		if seen || (value != "0" && value != "1") {
			return false, ErrUnverified
		}
		seen, empty = true, value == "0"
	}
	if !seen {
		return false, ErrUnverified
	}
	return empty, nil
}

// Terminate is called only after admission is fenced for the exact run. A
// different invocation cannot inherit the scope or a pending kill operation.
func (g *Cgroup) Terminate(ctx context.Context, fenced Run) error {
	if g.managerOwned || fenced != g.run {
		return ErrUnverified
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	empty, err := g.Empty()
	if err != nil || empty {
		return err
	}
	kill, err := g.control("cgroup.kill", syscall.O_WRONLY)
	if err != nil {
		return err
	}
	_, err = kill.WriteString("1")
	closeErr := kill.Close()
	if err != nil || closeErr != nil {
		return fmt.Errorf("scoped cgroup.kill: write=%v close=%v", err, closeErr)
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if empty, err := g.Empty(); err != nil || empty {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
