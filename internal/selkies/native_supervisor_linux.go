//go:build linux && amd64 && cgo

package selkies

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gosung/internal/clock"
	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/watchdog"
)

const maxChromeGrace = 5 * time.Second

type workloadKernel interface {
	createGroup(ChromeRun) (*os.File, uint64, error)
	spawn(*os.File) (*nativeChild, error)
	drain(context.Context, ChromeRun, string, *nativeChild, <-chan struct{}) error
	inspect(context.Context, ChromeRun) error
}

type nativeSupervisor struct {
	cfg          NativeConfig
	kernel       workloadKernel
	boot         string
	provision    bool
	bootstrapped bool
	publish      func(context.Context, *managedRun) (*nativePublisher, error)
	// Control serializes reservation, retirement and proof. The worker owns
	// process creation. Waiting for it is a barrier against late creation.
	control          sync.Mutex
	active           *managedRun
	progressDeadline atomic.Pointer[time.Time]
}

type managedRun struct {
	run     ChromeRun
	gate    *watchdog.Gate
	cancel  context.CancelFunc
	done    chan struct{}
	created atomic.Bool
	err     error // published with done
}

func (s *nativeSupervisor) startup(ctx context.Context) error {
	inventory, err := OpenRunInventory(s.cfg.Inventory)
	if err != nil {
		if _, stat := os.Lstat(s.cfg.Inventory); errors.Is(stat, os.ErrNotExist) && s.provision &&
			unusedBootstrap(s.cfg.Inventory) {
			return nil
		}
		return err
	}
	r, err := inventory.snapshot()
	if err != nil {
		return err
	}
	if !r.Run.Native || r.Run.Binding.Resource != s.cfg.Resource || r.Run.Binding.Scope.Member != s.cfg.Member {
		return errRunInventory
	}
	s.bootstrapped = true
	_, retireErr := inventory.retireNative(r.Run.ID)
	// Always attempt exact cleanup, including with a failed retirement
	// write. No gate is reconstructed and recovery still needs durability.
	drainErr := s.kernel.drain(ctx, r.Run, s.boot, nil, nil)
	return errors.Join(retireErr, drainErr)
}

func (s *nativeSupervisor) launch(ctx context.Context, binding lifecycle.WorkloadBinding) (ipc.WorkloadStatus, error) {
	s.control.Lock()
	defer s.control.Unlock()
	if err := ctx.Err(); err != nil {
		return ipc.WorkloadStatus{}, err
	}
	if !binding.Valid() || binding.Resource != s.cfg.Resource || binding.Scope.Member != s.cfg.Member || binding.BootID != s.boot {
		return ipc.WorkloadStatus{}, lifecycle.ErrAdapterDenied
	}
	if s.active != nil {
		if s.active.run.Binding != binding || s.active.gateTerminated() {
			return ipc.WorkloadStatus{}, lifecycle.ErrDenied
		}
		return ipc.WorkloadStatus{RunID: s.active.run.ID, Created: s.active.created.Load()}, nil
	}

	var run ChromeRun
	inventory, err := OpenRunInventory(s.cfg.Inventory)
	if err != nil {
		if !s.provision || s.bootstrapped {
			return ipc.WorkloadStatus{}, err
		}
		// Explicit bootstrap is single use even if publication is interrupted.
		s.bootstrapped = true
		if err := consumeBootstrap(s.cfg.Inventory); err != nil {
			return ipc.WorkloadStatus{}, err
		}
		inventory, run, err = provisionRunInventory(s.cfg.Inventory, binding, true)
	} else {
		run, err = inventory.reserveNative(binding)
	}
	if err != nil {
		return ipc.WorkloadStatus{}, err
	}
	gate, err := watchdog.NewGate(watchdog.Config{
		Scope: binding.Scope, WatchdogUID: binding.Resource.WatchdogUID,
		RunID: run.ID, Generation: binding.LeaseGeneration, Session: binding.Session, BootID: binding.BootID,
	})
	if err != nil {
		return ipc.WorkloadStatus{}, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	a := &managedRun{run: run, gate: gate, cancel: cancel, done: make(chan struct{})}
	s.active = a
	go func() {
		a.err = s.work(lifetime, inventory, a)
		a.cancel()
		close(a.done)
		if a.err != nil {
			log.Printf("Chrome run %s: %v", run.ID, a.err)
		}
	}()
	return ipc.WorkloadStatus{RunID: run.ID}, nil
}

func (a *managedRun) gateTerminated() bool {
	select {
	case <-a.gate.Done():
		return true
	default:
		return false
	}
}

func (s *nativeSupervisor) checkLease(uid uint32, req lease.Request) error {
	s.control.Lock()
	defer s.control.Unlock()
	if s.active == nil || s.active.gateTerminated() {
		return lifecycle.ErrDenied
	}
	select {
	case <-s.active.gate.FirstPermit():
		if !s.active.gate.Allowed() {
			return lifecycle.ErrDenied
		}
	default:
	}
	run := s.active.run
	b := run.Binding
	if !req.Valid() || uid != b.Resource.WatchdogUID || run.ID != req.RunID || b.Scope != req.Scope ||
		b.Session != req.Session || b.LeaseGeneration != req.Generation {
		return lifecycle.ErrDenied
	}
	return nil
}

func (s *nativeSupervisor) revoke(scope lease.Scope) {
	s.control.Lock()
	defer s.control.Unlock()
	if s.active != nil && s.active.run.Binding.Scope == scope {
		s.active.gate.Revoke()
		s.active.cancel()
	}
}

func (s *nativeSupervisor) stopActive(ctx context.Context) error {
	a := s.active
	if a == nil {
		return nil
	}
	a.gate.Revoke()
	a.cancel()
	select {
	case <-a.done:
		s.active = nil
		return a.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *nativeSupervisor) verify(ctx context.Context, previous *lifecycle.InterruptedService) error {
	s.control.Lock()
	defer s.control.Unlock()
	// A live worker can be inside an inventory publication. Join it before
	// reading the record, but only after checking the scope to be retired.
	if s.active != nil {
		if previous != nil && !coversRun(*previous, s.active.run.Binding, 0) {
			return errRunInventory
		}
		if err := s.stopActive(ctx); err != nil {
			return err
		}
	}
	inventory, err := OpenRunInventory(s.cfg.Inventory)
	if err != nil {
		return err
	}
	r, err := inventory.snapshot()
	if err != nil {
		return err
	}
	if !r.Run.Native || r.Run.Binding.Resource != s.cfg.Resource || r.Run.Binding.Scope.Member != s.cfg.Member {
		return errRunInventory
	}
	if previous == nil {
		prior := r.Run.Binding.InterruptedService
		prior.SafetyEvent = max(prior.SafetyEvent, r.RevocationEvent)
		previous = &prior
	}
	if !coversRun(*previous, r.Run.Binding, r.RevocationEvent) {
		return errRunInventory
	}
	if _, err := inventory.retireNative(r.Run.ID); err != nil {
		return err
	}
	verifier := &ChromeQuiescenceVerifier{
		inventory: inventory, supervisor: s, bootID: func() (string, error) { return s.boot, nil },
		inspect: s.kernel.inspect,
	}
	return verifier.VerifyQuiescence(ctx, *previous)
}

func coversRun(previous lifecycle.InterruptedService, binding lifecycle.WorkloadBinding, retired int64) bool {
	return previous.Installation == binding.Installation && previous.Epoch == binding.Epoch &&
		previous.BootID == binding.BootID && previous.Resource == binding.Resource &&
		previous.SafetyEvent >= max(binding.SafetyEvent, retired)
}

// The verifier holds the inventory lock and the caller has joined the only
// launch worker. Startup never resumes a prior token. Chrome's worker has no
// delivery channel or network socket, so there is no external publisher or
// listener to preserve. A preceding, durable retirement fences redispatch.
func (s *nativeSupervisor) FenceAndObserve(ctx context.Context, run ChromeRun) (ChromeRevocation, error) {
	if !run.Native || s.active != nil {
		return ChromeRevocation{}, errRunInventory
	}
	if err := s.kernel.drain(ctx, run, s.boot, nil, nil); err != nil {
		return ChromeRevocation{}, err
	}
	return ChromeRevocation{
		Run: run, ObservedBoot: s.boot, LaunchSettled: true, PublishersAndPermitsFenced: true,
		AdmissionClosed: true, NetworkClosed: true, NoUnresolvedFault: true,
	}, nil
}

// Only the active launch worker sets a deadline. A stalled launch or
// rundown must stop the independent manager heartbeats even when the
// control endpoint itself remains schedulable.
func (s *nativeSupervisor) limitProgress(period time.Duration) func() {
	deadline := time.Now().Add(period)
	s.progressDeadline.Store(&deadline)
	return func() { s.progressDeadline.Store(nil) }
}

func (s *nativeSupervisor) work(ctx context.Context, i *RunInventory, a *managedRun) (failure error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	run := a.run
	var child *nativeChild
	var publisher *nativePublisher
	var armed bool
	var fault EnforcementFault
	defer func() {
		defer s.limitProgress(7 * time.Second)()
		a.gate.Revoke()
		cleanup, stop := context.WithTimeout(context.Background(), 6*time.Second)
		defer stop()
		var grace <-chan struct{}
		if child != nil && child.pidfd >= 0 {
			defer syscall.Close(child.pidfd)
			at, err := (clock.Native{}).Observe()
			if err == nil {
				timer, err := clock.NewAlarm(at.BootBefore+maxChromeGrace, at.Wall.Add(maxChromeGrace))
				if err == nil {
					defer timer.Stop()
					grace = timer.Done()
				}
			}
		}
		// Allow an ordinary lease denial or expiry to reach the child's
		// exit status. A hung watchdog must neither extend grace nor
		// appear to have provided a clean settlement.
		if publisher != nil && ctx.Err() == nil && fault == "" {
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-publisher.processDone:
			case <-timer.C:
				fault = WatchdogFault
				failure = errors.Join(failure, errors.New("watchdog did not confirm an ordinary exit"))
			case <-ctx.Done():
			}
			timer.Stop()
		}
		cancel()
		// PublisherOpen already protects interrupted cleanup. No disk
		// write or wait for the publisher can delay the scoped hard stop.
		drainErr := s.kernel.drain(cleanup, run, s.boot, child, grace)
		inspection := s.kernel.inspect(cleanup, run)
		if child != nil {
			select {
			case <-child.done:
			case <-cleanup.Done():
				drainErr = errors.Join(drainErr, cleanup.Err())
			}
		}
		if publisher != nil {
			select {
			case <-publisher.processDone:
				if publisher.processErr != nil && fault == "" {
					fault = WatchdogFault
					failure = errors.Join(failure, publisher.processErr)
				}
			case <-cleanup.Done():
				fault = WatchdogFault
				failure = errors.Join(failure, cleanup.Err())
			}
			select {
			case <-publisher.gateDone:
				if err := publisher.gateErr; err != nil && !errors.Is(err, context.Canceled) &&
					!errors.Is(err, io.EOF) && !errors.Is(err, lease.ErrExpired) {
					if fault == "" {
						fault = AdmissionFault
					}
					failure = errors.Join(failure, err)
				}
			case <-cleanup.Done():
				if fault == "" {
					fault = AdmissionFault
				}
				failure = errors.Join(failure, cleanup.Err())
			}
		}
		_, retired := i.retireNative(run.ID)
		if fault != "" {
			failure = errors.Join(failure, i.RecordFault(run.ID, fault))
		}
		if drainErr != nil || inspection != nil {
			failure = errors.Join(failure, i.RecordFault(run.ID, ContainmentFault))
		}
		if armed && failure == nil && retired == nil && drainErr == nil && inspection == nil && fault == "" {
			failure = i.setPublisher(run.ID, false)
		}
		failure = errors.Join(failure, retired, drainErr, inspection)
	}()

	if err := i.setPublisher(run.ID, true); err != nil {
		return err
	}
	armed = true
	var err error
	publisher, err = s.publish(ctx, a)
	if err != nil {
		fault = WatchdogFault
		return err
	}
	// A first lease has its own finite startup budget. The existing Gate
	// uses suspend-aware clocks for every accepted permit after that point.
	now, err := (clock.Native{}).Observe()
	if err != nil {
		fault = WatchdogFault
		return err
	}
	first, err := clock.NewAlarm(now.BootBefore+lease.MaxDuration, now.Wall.Add(lease.MaxDuration))
	if err != nil {
		fault = WatchdogFault
		return err
	}
	defer first.Stop()
	select {
	case <-a.gate.FirstPermit():
	case <-a.gate.Done():
	case <-first.Done():
	case <-ctx.Done():
	}
	if a.gate.Allowed() && ctx.Err() == nil {
		doneCreating := s.limitProgress(3 * time.Second)
		child, run, err = s.create(i, run, a.gate)
		doneCreating()
		if err != nil {
			fault = ContainmentFault
			return err
		}
	}
	if child != nil {
		a.created.Store(true)
		select {
		case <-child.done:
			if a.gate.Allowed() && ctx.Err() == nil {
				fault = ContainmentFault
				return errors.Join(errors.New("Chrome exited during authorization"), child.err)
			}
		case <-a.gate.Done():
		case <-ctx.Done():
		}
	}

	return nil
}

func (s *nativeSupervisor) create(i *RunInventory, run ChromeRun, gate *watchdog.Gate) (*nativeChild, ChromeRun, error) {
	if err := i.beginNative(run); err != nil {
		return nil, run, err
	}
	group, inode, err := s.kernel.createGroup(run)
	if err != nil {
		return nil, run, err
	}
	defer group.Close()
	run, err = i.pinNative(run, inode)
	if err != nil {
		return nil, run, err
	}
	if !gate.Allowed() {
		return nil, run, nil
	}
	child, err := s.kernel.spawn(group)
	if err != nil {
		return child, run, err
	}
	return child, run, i.confirmNative(run)
}

type nativePublisher struct {
	processDone, gateDone chan struct{}
	processErr, gateErr   error
}

func (s *nativeSupervisor) watch(ctx context.Context, a *managedRun) (*nativePublisher, error) {
	b := a.run.Binding
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer write.Close()
	cmd := exec.CommandContext(ctx, s.cfg.Watchdog,
		"-socket-dir", s.cfg.GosungDir, "-server-uid", strconv.FormatUint(uint64(s.cfg.GosungUID), 10),
		"-member", b.Scope.Member, "-resource", b.Scope.Resource, "-day", b.Scope.Day,
		"-run-id", a.run.ID, "-generation", b.LeaseGeneration, "-session", b.Session, "-boot", b.BootID,
		"-enforcement-fd", "3")
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{write}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = credential(b.Resource.WatchdogUID, s.cfg.AccessGID)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Start(); err != nil {
		read.Close()
		return nil, err
	}
	p := &nativePublisher{processDone: make(chan struct{}), gateDone: make(chan struct{})}
	go func() {
		p.processErr = cmd.Wait()
		if errors.Is(p.processErr, context.Canceled) && cmd.ProcessState.Success() {
			p.processErr = nil
		}
		close(p.processDone)
	}()
	go func() {
		p.gateErr = a.gate.Run(ctx, read)
		close(p.gateDone)
	}()
	return p, nil
}
