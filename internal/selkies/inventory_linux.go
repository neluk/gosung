//go:build linux && cgo

package selkies

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"gosung/internal/clock"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
)

const (
	inventoryName  = "run.json"
	inventoryStage = "run.pending"
	inventoryLimit = 4096
	launchReserved = "reserved"
	launchCreating = "creating"
	launchCreated  = "created"
)

var errRunInventory = errors.New("Chrome run inventory unavailable or unresolved")

type ChromeRun struct {
	ID          string
	Binding     lifecycle.WorkloadBinding
	ContainerID string
	Native      bool   `json:",omitempty"`
	GroupInode  uint64 `json:",omitempty"`
}

func (r ChromeRun) SupervisorUnit() string { return "gosungchrome" + r.ID + ".service" }
func (r ChromeRun) WorkloadSlice() string  { return "gosungchrome" + r.ID + ".slice" }
func (r ChromeRun) ContainerName() string  { return "gosung-phase5-" + r.ID }
func (r ChromeRun) ContainerLabel() string { return "gosung.phase5=" + r.ID }

type EnforcementFault string

const (
	WatchdogFault    EnforcementFault = "watchdog"
	AdmissionFault   EnforcementFault = "admission"
	ContainmentFault EnforcementFault = "containment"
)

func (f EnforcementFault) valid() bool {
	return f == WatchdogFault || f == AdmissionFault || f == ContainmentFault
}

type runRecord struct {
	Version         int
	Run             ChromeRun
	Launch          string
	RevocationEvent int64            `json:",omitempty"`
	VerifiedBoot    string           `json:",omitempty"`
	PublisherOpen   bool             `json:",omitempty"`
	Fault           EnforcementFault `json:",omitempty"`
}

func (r runRecord) valid() bool {
	if r.Version != 1 || !lease.ValidToken(r.Run.ID) || !r.Run.Binding.Valid() ||
		r.Fault != "" && !r.Fault.valid() || r.PublisherOpen && !r.Run.Native {
		return false
	}
	if r.Run.Native {
		if r.Run.ContainerID != "" ||
			r.Launch == launchReserved && r.Run.GroupInode != 0 ||
			r.Launch == launchCreated && r.Run.GroupInode == 0 {
			return false
		}
	} else if r.Run.GroupInode != 0 ||
		r.Launch == launchCreated && !validContainerID(r.Run.ContainerID) ||
		r.Launch != launchCreated && r.Run.ContainerID != "" {
		return false
	}
	switch r.Launch {
	case launchReserved, launchCreating, launchCreated:
	default:
		return false
	}
	return r.RevocationEvent == 0 && r.VerifiedBoot == "" || r.RevocationEvent >= r.Run.Binding.SafetyEvent &&
		(r.VerifiedBoot == "" || !r.PublisherOpen && r.Fault == "" && clock.ValidBootID(r.VerifiedBoot))
}

func newRun(binding lifecycle.WorkloadBinding) runRecord {
	return runRecord{Version: 1, Run: ChromeRun{ID: lease.NewToken(), Binding: binding}, Launch: launchReserved}
}

// RunInventory has one slot for one enrollment. The trusted host chooses a
// path with protected ancestors, outside all member and workload mounts.
// All cooperating supervisors serialize mutations and creation using the
// directory inode. A failed lock never grants a launch or a proof.
type RunInventory struct{ path string }

// OpenRunInventory opens an existing inventory. Missing state is never
// implicitly provisioned, even when its directory exists.
func OpenRunInventory(path string) (*RunInventory, error) {
	i := &RunInventory{path: path}
	if err := i.withRecord(func(_ *os.File, _ runRecord) error { return nil }); err != nil {
		return nil, err
	}
	return i, nil
}

// ProvisionRunInventory is explicit bootstrap for a trusted host enrolling
// its first controlled run. It may not be used to replace lost inventory or
// adopt an installation with untracked effects.
func ProvisionRunInventory(path string, binding lifecycle.WorkloadBinding) (*RunInventory, ChromeRun, error) {
	return provisionRunInventory(path, binding, false)
}

func provisionRunInventory(path string, binding lifecycle.WorkloadBinding, native bool) (*RunInventory, ChromeRun, error) {
	i := &RunInventory{path: path}
	if !i.validPath() || !binding.Valid() {
		return nil, ChromeRun{}, errRunInventory
	}
	parent, err := openInventoryParent(path)
	if err != nil {
		return nil, ChromeRun{}, err
	}
	defer parent.Close()
	if err := syscall.Mkdirat(int(parent.Fd()), filepath.Base(path), 0700); err != nil {
		return nil, ChromeRun{}, err
	}
	if err := parent.Sync(); err != nil {
		return nil, ChromeRun{}, err
	}
	dir, err := i.lock()
	if err != nil {
		return nil, ChromeRun{}, err
	}
	defer dir.Close()
	record := newRun(binding)
	record.Run.Native = native
	if err := publishRun(dir, record); err != nil {
		return nil, ChromeRun{}, err
	}
	return i, record.Run, nil
}

// Reserve returns the same intent for an exact retry while the run is open.
// A new epoch can replace the prior slot only after durable quiescence, and
// requires a binding from a later RUNNING checkpoint.
func (i *RunInventory) Reserve(binding lifecycle.WorkloadBinding) (ChromeRun, error) {
	return i.reserve(binding, false)
}

func (i *RunInventory) reserve(binding lifecycle.WorkloadBinding, native bool) (ChromeRun, error) {
	var run ChromeRun
	err := i.withRecord(func(dir *os.File, prior runRecord) error {
		if binding.Valid() && prior.Run.Native == native && prior.Run.Binding == binding && prior.RevocationEvent == 0 && prior.Fault == "" {
			run = prior.Run
			return nil
		}
		old := prior.Run.Binding
		if !binding.Valid() || prior.Run.Native != native || binding.Installation != old.Installation || binding.Resource != old.Resource ||
			binding.Epoch == old.Epoch || binding.LeaseGeneration == old.LeaseGeneration ||
			prior.Fault != "" || prior.VerifiedBoot == "" || binding.SafetyEvent <= prior.RevocationEvent {
			return fmt.Errorf("%w: stale authority or previous run unsettled", errRunInventory)
		}
		next := newRun(binding)
		next.Run.Native = native
		if err := publishRun(dir, next); err != nil {
			return err
		}
		run = next.Run
		return nil
	})
	return run, err
}

// CreateWorkload serializes the trusted launch callback with recovery. Before
// invoking it, the inventory commits the intent and the creating state. The
// callback must use the reserved names/label for every effect, including any
// asynchronous request, and return the full immutable Docker ID after creation.
// No second callback may run for an interrupted creation.
func (i *RunInventory) CreateWorkload(ctx context.Context, runID string,
	create func(context.Context, ChromeRun) (string, error),
) error {
	if ctx == nil || create == nil {
		return errRunInventory
	}
	return i.withRecord(func(dir *os.File, record runRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if record.Run.Native || record.Run.ID != runID || record.Launch != launchReserved || record.RevocationEvent != 0 || record.Fault != "" {
			return fmt.Errorf("%w: launch is not reserved", errRunInventory)
		}
		record.Launch = launchCreating
		if err := publishRun(dir, record); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		id, err := create(ctx, record.Run)
		if err != nil {
			return err
		}
		if !validContainerID(id) {
			return fmt.Errorf("%w: invalid created container ID", errRunInventory)
		}
		record.Launch, record.Run.ContainerID = launchCreated, id
		return publishRun(dir, record)
	})
}

// RecordFault preserves the first classified independent enforcement fault.
// The host must keep access denied if the fault cannot be published. A
// recorded fault bars automatic recovery, even after workload removal.
func (i *RunInventory) RecordFault(runID string, fault EnforcementFault) error {
	return i.withRecord(func(dir *os.File, record runRecord) error {
		if record.Run.ID != runID || !fault.valid() {
			return errRunInventory
		}
		if record.Fault != "" {
			return nil
		}
		record.Fault = fault
		record.VerifiedBoot = ""
		return publishRun(dir, record)
	})
}

func (i *RunInventory) validPath() bool {
	return filepath.IsAbs(i.path) && i.path == filepath.Clean(i.path) && i.path != "/"
}

func (i *RunInventory) lock() (*os.File, error) {
	if !i.validPath() {
		return nil, errRunInventory
	}
	parent, err := openInventoryParent(i.path)
	if err != nil {
		return nil, errors.Join(errRunInventory, err)
	}
	defer parent.Close()
	fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(i.path),
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(errRunInventory, err)
	}
	dir := os.NewFile(uintptr(fd), i.path)
	var info syscall.Stat_t
	if err = syscall.Fstat(fd, &info); err == nil &&
		(info.Uid != uint32(os.Geteuid()) || info.Mode&0777 != 0700) {
		err = errors.New("inventory directory must be private and owned by the supervisor")
	}
	if err == nil {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		dir.Close()
		return nil, errors.Join(errRunInventory, err)
	}
	return dir, nil
}

func openInventoryParent(path string) (*os.File, error) {
	parent := filepath.Dir(path)
	fd, err := syscall.Open(parent, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), parent)
	var info syscall.Stat_t
	if err := syscall.Fstat(fd, &info); err != nil {
		file.Close()
		return nil, err
	}
	if info.Uid != uint32(os.Geteuid()) || info.Mode&0022 != 0 {
		file.Close()
		return nil, errors.New("inventory parent must be protected and owned by the supervisor")
	}
	return file, nil
}

func (i *RunInventory) withRecord(use func(*os.File, runRecord) error) error {
	dir, err := i.lock()
	if err != nil {
		return err
	}
	defer dir.Close()
	record, err := readRun(dir)
	if err != nil {
		return errors.Join(errRunInventory, err)
	}
	// If a prior writer died after rename, settle the directory before using
	// the visible name as either a launch reservation or a durable fence.
	if err := dir.Sync(); err != nil {
		return errors.Join(errRunInventory, err)
	}
	return use(dir, record)
}

func readRun(dir *os.File) (runRecord, error) {
	var record runRecord
	fd := int(dir.Fd())
	stage, err := syscall.Openat(fd, inventoryStage, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		syscall.Close(stage)
		return record, errors.New("inventory publication was interrupted")
	}
	if !errors.Is(err, syscall.ENOENT) {
		return record, err
	}
	f, err := syscall.Openat(fd, inventoryName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return record, err
	}
	file := os.NewFile(uintptr(f), inventoryName)
	defer file.Close()
	var info syscall.Stat_t
	if err := syscall.Fstat(f, &info); err != nil {
		return record, err
	}
	if info.Mode&syscall.S_IFMT != syscall.S_IFREG || info.Mode&0777 != 0600 ||
		info.Uid != uint32(os.Geteuid()) || info.Nlink != 1 {
		return record, errors.New("inventory record must be private, regular and singly linked")
	}
	data, err := io.ReadAll(io.LimitReader(file, inventoryLimit+1))
	if err != nil {
		return record, err
	}
	if len(data) > inventoryLimit || json.Unmarshal(data, &record) != nil || !record.valid() {
		return record, errors.New("invalid inventory record")
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(data, canonical) {
		return record, errors.New("noncanonical inventory record")
	}
	return record, nil
}

func publishRun(dir *os.File, record runRecord) error {
	if err := stageRun(dir, record); err != nil {
		return err
	}
	fd := int(dir.Fd())
	if err := syscall.Renameat(fd, inventoryStage, fd, inventoryName); err != nil {
		return err
	}
	return dir.Sync()
}

func stageRun(dir *os.File, record runRecord) error {
	data, err := json.Marshal(record)
	if err != nil || len(data) > inventoryLimit || !record.valid() {
		return errRunInventory
	}
	fd := int(dir.Fd())
	stage, err := syscall.Openat(fd, inventoryStage,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(stage), inventoryStage)
	err = file.Chmod(0600)
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
