//go:build linux && amd64 && cgo

package inert

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func expectControlFlags(f *os.File, want uintptr) error {
	const mask = oPath | syscall.O_ACCMODE | syscall.O_NONBLOCK
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFL, 0)
	if errno != 0 {
		return errno
	}
	if flags&mask != want {
		return fmt.Errorf("control descriptor flags: got %#x, want %#x (mask %#x)", flags&mask, want, mask)
	}
	return nil
}

func TestCgroupControlMetadata(t *testing.T) {
	group, err := fixtureGroup(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if group == "/" {
		t.Skip("no observable non-root cgroup for metadata checks")
	}
	dir, err := openFixtureGroup(group)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	reference, err := openAt(dir, "cgroup.kill", oPath, true)
	if errors.Is(err, syscall.ENOENT) {
		t.Skip("current cgroup has no cgroup.kill control")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer reference.Close()
	killPin := pin(t, reference)

	if invalid, err := openAt(dir, "cgroup.kill", oPath|syscall.O_NONBLOCK, true); !errors.Is(err, syscall.EINVAL) {
		if invalid != nil {
			invalid.Close()
		}
		t.Fatalf("openat2 accepted incompatible flags or returned the wrong error: %v", err)
	}
	t.Log("kernel openat2 rejected O_PATH|O_NONBLOCK with EINVAL")

	scope := Cgroup{dir: dir, pin: pin(t, dir), run: testRun(t)}
	metadata, err := scope.control("cgroup.kill", oPath)
	if err != nil {
		t.Fatalf("production metadata open: %v", err)
	}
	defer metadata.Close()
	if err := expectControlFlags(metadata, oPath); err != nil {
		t.Fatal(err)
	}
	if err := verifyCgroup(metadata, killPin); err != nil {
		t.Fatalf("metadata descriptor differs from the original control inode: %v", err)
	}
	if err := checkKillOutput(metadata, metadata, killPin); !errors.Is(err, ErrUnverified) {
		t.Fatalf("actuator output check accepted metadata-only descriptor: %v", err)
	}
	t.Logf("production metadata open matched cgroup.kill device=%d inode=%d with O_PATH alone", killPin.Device, killPin.Inode)

	events, err := scope.control("cgroup.events", syscall.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	if err := expectControlFlags(events, syscall.O_RDONLY|syscall.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(io.LimitReader(events, 4097))
	if err != nil {
		t.Fatal(err)
	}
	if empty, err := population(raw); err != nil || empty {
		t.Fatalf("read current cgroup.events: %q, empty=%t err=%v", raw, empty, err)
	}
	eventPin := pin(t, events)
	if eventPin == killPin || !errors.Is(verifyCgroup(metadata, eventPin), ErrUnverified) {
		t.Fatal("cgroup.kill metadata accepted the distinct cgroup.events inode")
	}
	if err := checkKillOutput(metadata, events, killPin); !errors.Is(err, ErrUnverified) {
		t.Fatalf("actuator output check accepted the wrong control file: %v", err)
	}
	t.Log("cgroup.events retained O_RDONLY|O_NONBLOCK and reported populated 1")

	scope.pin = killPin
	if invalid, err := scope.control("cgroup.kill", oPath); !errors.Is(err, ErrUnverified) {
		if invalid != nil {
			invalid.Close()
		}
		t.Fatalf("control open accepted a control inode as the directory pin: %v", err)
	}
	scope.pin = pin(t, dir)
	if invalid, err := scope.control(".", oPath); !errors.Is(err, ErrUnverified) {
		if invalid != nil {
			invalid.Close()
		}
		t.Fatalf("control open accepted a directory as a regular control: %v", err)
	}
}

func TestCgroupControlMetadataRejectsSymlink(t *testing.T) {
	// cgroupfs cannot contain fixture symlinks. Exercise the same production
	// opener and same-mount/no-link policy on a disposable directory.
	path := t.TempDir()
	dir := file(t, path)
	if err := os.WriteFile(filepath.Join(path, "original"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("original", filepath.Join(path, "replacement")); err != nil {
		t.Fatal(err)
	}
	if f, err := openAt(dir, "replacement", oPath, true); !errors.Is(err, syscall.ELOOP) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("metadata open accepted a symlink or returned the wrong error: %v", err)
	}
}
