//go:build linux && cgo

package selkies

import (
	"errors"
	"os"
	"syscall"

	"gosung/internal/lifecycle"
)

func (i *RunInventory) snapshot() (runRecord, error) {
	var record runRecord
	err := i.withRecord(func(_ *os.File, current runRecord) error {
		record = current
		return nil
	})
	return record, err
}

func (i *RunInventory) beginNative(run ChromeRun) error {
	return i.withRecord(func(dir *os.File, r runRecord) error {
		if !run.Native || r.Run != run || r.Launch != launchReserved || r.RevocationEvent != 0 || r.Fault != "" {
			return errRunInventory
		}
		r.Launch = launchCreating
		return publishRun(dir, r)
	})
}

func (i *RunInventory) pinNative(run ChromeRun, inode uint64) (ChromeRun, error) {
	err := i.withRecord(func(dir *os.File, r runRecord) error {
		if !run.Native || r.Run != run || r.Launch != launchCreating ||
			run.GroupInode != 0 || inode == 0 || r.RevocationEvent != 0 || r.Fault != "" {
			return errRunInventory
		}
		r.Run.GroupInode = inode
		if err := publishRun(dir, r); err != nil {
			return err
		}
		run = r.Run
		return nil
	})
	return run, err
}

func (i *RunInventory) confirmNative(run ChromeRun) error {
	return i.withRecord(func(dir *os.File, r runRecord) error {
		if !run.Native || r.Run != run || r.Launch != launchCreating ||
			run.GroupInode == 0 || r.RevocationEvent != 0 || r.Fault != "" {
			return errRunInventory
		}
		r.Launch = launchCreated
		return publishRun(dir, r)
	})
}

// Retirement survives a supervisor crash during shutdown. Creation can never
// resume for this token, including after the supervisor or host restarts.
func (i *RunInventory) retireNative(runID string) (ChromeRun, error) {
	var run ChromeRun
	err := i.withRecord(func(dir *os.File, r runRecord) error {
		if !r.Run.Native || r.Run.ID != runID {
			return errRunInventory
		}
		run = r.Run
		if r.RevocationEvent == 0 {
			r.RevocationEvent = r.Run.Binding.SafetyEvent
			return publishRun(dir, r)
		}
		return nil
	})
	return run, err
}

func (i *RunInventory) reserveNative(b lifecycle.WorkloadBinding) (ChromeRun, error) {
	return i.reserve(b, true)
}

// Bootstrap never recreates a lost run directory. The independently synced
// marker is consumed before the first reservation and is never rotated.
const bootstrapMarker = "chrome-enrolled"

func unusedBootstrap(path string) bool {
	dir, err := openInventoryParent(path)
	if err != nil {
		return false
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), bootstrapMarker, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		syscall.Close(fd)
	}
	return errors.Is(err, syscall.ENOENT)
}

func consumeBootstrap(path string) error {
	dir, err := openInventoryParent(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), bootstrapMarker,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), bootstrapMarker)
	return errors.Join(file.Sync(), file.Close(), dir.Sync())
}

// Arm before the watchdog can deliver a first permit. A supervisor crash
// during this interval leaves independent fault provenance unresolved.
func (i *RunInventory) setPublisher(runID string, open bool) error {
	return i.withRecord(func(dir *os.File, r runRecord) error {
		if !r.Run.Native || r.Run.ID != runID || r.PublisherOpen == open ||
			open && (r.Launch != launchReserved || r.RevocationEvent != 0 || r.Fault != "") ||
			!open && (r.RevocationEvent == 0 || r.Fault != "") {
			return errRunInventory
		}
		r.PublisherOpen = open
		return publishRun(dir, r)
	})
}
