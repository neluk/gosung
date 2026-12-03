//go:build linux && amd64

package inert

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"syscall"
)

type Profile struct {
	mu         sync.Mutex
	dir        *os.File
	supervisor *os.File
	run        Run
	state      *os.File
	marker     Identity
}

// AcquireProfile takes custody of a dedicated, preprovisioned inode. The
// parent handle and worker identity come from the protected fixture claim.
func AcquireProfile(parent, state *os.File, parentPin, pin Identity, uid, gid uint32, run Run) (*Profile, error) {
	actual, err := fileIdentity(parent)
	if err != nil || actual != parentPin || !run.valid() || uid == 0 || gid == 0 {
		return nil, ErrUnverified
	}
	f, err := openAt(parent, "worker", syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		return nil, err
	}
	e := ExpectedTransfer{Message: Transfer{Kind: ProfileHandle}, Object: pin, ProfileUID: uid, ProfileGID: gid}
	if err := e.validate(f); err != nil {
		f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	custody, marker, err := recordCustody(state, run, pin)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Profile{dir: f, run: run, state: custody, marker: marker}, nil
}

const custodyFile = "profile.active"

func recordCustody(state *os.File, run Run, pin Identity) (*os.File, Identity, error) {
	if state == nil {
		return nil, Identity{}, ErrUnverified
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(state.Fd()), &st) != nil || st.Mode != syscall.S_IFDIR|0700 ||
		st.Uid != uint32(os.Geteuid()) {
		return nil, Identity{}, ErrUnverified
	}
	retained, err := dup(state)
	if err != nil {
		return nil, Identity{}, err
	}
	fd, err := syscall.Openat(int(state.Fd()), custodyFile, syscall.O_WRONLY|syscall.O_CREAT|
		syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		retained.Close()
		return nil, Identity{}, err
	}
	marker := os.NewFile(uintptr(fd), custodyFile)
	data, _ := json.Marshal(struct {
		Run       Run
		Directory Identity
	}{run, pin})
	id, statErr := fileIdentity(marker)
	_, writeErr := marker.Write(data)
	if err := errors.Join(statErr, writeErr, marker.Sync(), marker.Close(), retained.Sync()); err != nil {
		retained.Close()
		return nil, Identity{}, err
	}
	return retained, id, nil
}

func dup(f *os.File) (*os.File, error) {
	fd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_DUPFD_CLOEXEC, 3)
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(fd, f.Name()), nil
}

// Attach provides the same locked OFD to a verified supervisor incarnation.
// Only an exited incarnation may be replaced.
func (p *Profile) Attach(run Run, supervisor *os.File, expected Process) (*os.File, error) {
	return p.attach(run, supervisor, expected, nil)
}

func (p *Profile) AttachVerified(run Run, proof *VerifiedLaunch) (*os.File, error) {
	if proof == nil || proof.run != run || proof.process.Cgroup != supervisorRole.group() {
		return nil, ErrUnverified
	}
	return p.attach(run, proof.objects.pid, proof.process, proof)
}

func (p *Profile) attach(run Run, supervisor *os.File, expected Process, proof *VerifiedLaunch) (*os.File, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dir == nil || p.run != run || !run.valid() {
		return nil, ErrUnverified
	}
	actual, err := observeWithLaunch(supervisor, proof)
	if err != nil || actual != expected {
		return nil, ErrUnverified
	}
	if p.supervisor != nil {
		exited, err := pollExit(p.supervisor)
		if err != nil || !exited {
			return nil, ErrUnverified
		}
	}
	handle, err := dup(supervisor)
	if err != nil {
		return nil, err
	}
	copy, err := dup(p.dir)
	if err != nil {
		handle.Close()
		return nil, err
	}
	if p.supervisor != nil {
		p.supervisor.Close()
	}
	p.supervisor = handle
	return copy, nil
}

// Release requires independent proof about both role scopes and publishers.
// A custodian failure leaves lifecycle recovery fenced independently of flock.
func (p *Profile) Release(run Run, workload, watchdog *Cgroup, publisher *PublisherWitness) error {
	return p.release(run, func() error {
		if workload == nil || watchdog == nil || workload.run != run || watchdog.run != run ||
			workload.pin == watchdog.pin || workload.watchdog || !watchdog.watchdog || publisher == nil || publisher.run != run {
			return ErrUnverified
		}
		if !publisher.closed() {
			return ErrUnverified
		}
		for _, role := range []*Cgroup{workload, watchdog} {
			if empty, err := role.Empty(); err != nil || !empty {
				return ErrUnverified
			}
		}
		return nil
	})
}

func (p *Profile) release(run Run, quiescent func() error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dir == nil || p.run != run || !run.valid() || quiescent() != nil {
		return ErrUnverified
	}
	if p.supervisor != nil {
		exited, err := pollExit(p.supervisor)
		if err != nil || !exited {
			return ErrUnverified
		}
		p.supervisor.Close()
		p.supervisor = nil
	}
	marker, err := openAt(p.state, custodyFile, oPath, true)
	if err != nil {
		return err
	}
	id, err := fileIdentity(marker)
	marker.Close()
	if err != nil || id != p.marker {
		return ErrUnverified
	}
	err = p.dir.Close() // Do not unlock the shared open file description.
	p.dir = nil
	if err != nil {
		return err
	}
	if err := unlink(p.state, custodyFile, false); err != nil {
		return err
	}
	err = errors.Join(p.state.Sync(), p.state.Close())
	p.state = nil
	return err
}
