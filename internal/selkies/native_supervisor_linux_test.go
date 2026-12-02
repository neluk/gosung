//go:build linux && amd64 && cgo

package selkies

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/unixwire"
	"gosung/internal/watchdog"
)

type supervisorFixtureKernel struct {
	dir             string
	mu              sync.Mutex
	child           *exec.Cmd
	result          *nativeChild
	creates, spawns int
	block           bool
}

func (k *supervisorFixtureKernel) createGroup(run ChromeRun) (*os.File, uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	r, err := (&RunInventory{path: k.dir}).snapshot()
	if err != nil || r.Launch != launchCreating || !r.PublisherOpen || r.Run != run {
		return nil, 0, errors.New("fixture creation preceded durable intent")
	}
	k.creates++
	f, err := os.Open(k.dir)
	return f, 1234, err
}

func (k *supervisorFixtureKernel) spawn(_ *os.File) (*nativeChild, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	r, err := (&RunInventory{path: k.dir}).snapshot()
	if err != nil || r.Run.GroupInode != 1234 {
		return nil, errors.New("fixture spawn preceded durable containment identity")
	}
	k.spawns++
	k.child = exec.Command("/usr/bin/sleep", "60")
	k.child.Env = []string{}
	if err := k.child.Start(); err != nil {
		return nil, err
	}
	k.result = &nativeChild{pidfd: -1, done: make(chan struct{})}
	go func(cmd *exec.Cmd, child *nativeChild) {
		child.err = cmd.Wait()
		close(child.done)
	}(k.child, k.result)
	return k.result, nil
}

func (k *supervisorFixtureKernel) drain(ctx context.Context, _ ChromeRun, _ string, _ *nativeChild, _ <-chan struct{}) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.block {
		return errors.New("fixture cannot prove termination")
	}
	if k.result != nil {
		_ = k.child.Process.Kill()
		select {
		case <-k.result.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (k *supervisorFixtureKernel) inspect(ctx context.Context, _ ChromeRun) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.block {
		return errors.New("fixture cgroup state is unknown")
	}
	if k.result != nil {
		select {
		case <-k.result.done:
		default:
			return errors.New("fixture process survived")
		}
	}
	return ctx.Err()
}

type supervisorFixturePublisher struct {
	permit time.Duration
	fail   chan error
}

func (f supervisorFixturePublisher) publish(ctx context.Context, a *managedRun) (*nativePublisher, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	pipe, err := watchdog.NewPipe(write)
	if err != nil {
		read.Close()
		write.Close()
		return nil, err
	}
	p := &nativePublisher{processDone: make(chan struct{}), gateDone: make(chan struct{})}
	go func() {
		p.gateErr = a.gate.Run(ctx, read)
		close(p.gateDone)
	}()
	go func() {
		defer pipe.Close()
		defer close(p.processDone)
		b := a.run.Binding
		now, err := (clock.Native{}).Observe()
		if err != nil {
			p.processErr = err
			return
		}
		expires := now.BootBefore + f.permit
		p.processErr = pipe.Authorize(lease.Permit{Grant: lease.Grant{
			RunID: a.run.ID, Scope: b.Scope, Generation: b.LeaseGeneration, Session: b.Session,
			WatchdogUID: b.Resource.WatchdogUID, BootID: b.BootID, Nonce: lease.NewToken(),
			Issued: now.BootBefore, Expires: expires, SessionEnd: expires, WallEnd: now.Wall.Add(f.permit),
			Renewal: lease.MaxRenewal,
		}, Requested: now.BootBefore})
		if p.processErr != nil {
			return
		}
		select {
		case <-ctx.Done():
		case p.processErr = <-f.fail:
		}
	}()
	return p, nil
}

func nativeFixture(t *testing.T, binding lifecycle.WorkloadBinding) (*nativeSupervisor, *supervisorFixtureKernel, supervisorFixturePublisher) {
	t.Helper()
	dir := filepath.Join(protectedFixtureDir(t), "inventory")
	k := &supervisorFixtureKernel{dir: dir}
	p := supervisorFixturePublisher{permit: lease.MaxDuration, fail: make(chan error, 1)}
	s := &nativeSupervisor{cfg: NativeConfig{Inventory: dir, Resource: binding.Resource, Member: binding.Scope.Member},
		boot: binding.BootID, kernel: k, publish: p.publish, provision: true}
	t.Cleanup(func() {
		k.mu.Lock()
		k.block = false
		k.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.stopActive(ctx)
		_ = k.drain(ctx, ChromeRun{}, "", nil, nil)
	})
	return s, k, p
}

func confirmedNativeRun(t *testing.T, s *nativeSupervisor, b lifecycle.WorkloadBinding) string {
	t.Helper()
	first, err := s.launch(t.Context(), b)
	if err != nil || first.Created || !lease.ValidToken(first.RunID) {
		t.Fatalf("first launch: %+v, %v", first, err)
	}
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		retry, err := s.launch(t.Context(), b)
		if err == nil && retry.RunID != first.RunID {
			t.Fatalf("idempotent retry returned different run: %+v, %+v", first, retry)
		}
		if err == nil && retry.Created {
			return retry.RunID
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("launch did not confirm run %s", first.RunID)
	return ""
}

func TestNativeSupervisorHeadlessLifecycle(t *testing.T) {
	for _, name := range []string{"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_SESSION_ID", "DBUS_SESSION_BUS_ADDRESS"} {
		t.Setenv(name, "")
	}
	boot, err := (clock.Native{}).BootID()
	if err != nil {
		t.Fatal(err)
	}
	f := newRecoverySetupForBoot(t, boot)
	b, _ := f.bind(t, f.scope)
	s, k, _ := nativeFixture(t, b)
	if err := s.startup(t.Context()); err != nil {
		t.Fatal(err)
	}
	unrelated := exec.Command("/usr/bin/sleep", "60")
	if err := unrelated.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unrelated.Process.Kill(); _ = unrelated.Wait() }()
	wrong := b
	wrong.Scope.Member = "unrelated"
	if _, err := s.launch(t.Context(), wrong); !errors.Is(err, lifecycle.ErrAdapterDenied) {
		t.Fatalf("another member could claim the profile: %v", err)
	}
	id := confirmedNativeRun(t, s, b)
	req := lease.Request{RunID: id, Scope: b.Scope, Nonce: lease.NewToken(), Generation: b.LeaseGeneration, Session: b.Session}
	if err := s.checkLease(b.Resource.WatchdogUID, req); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*lease.Request){
		func(r *lease.Request) { r.Generation = lease.NewToken() },
		func(r *lease.Request) { r.Session = lease.NewToken() },
		func(r *lease.Request) { r.RunID = lease.NewToken() },
		func(r *lease.Request) { r.Scope.Member = "unrelated" },
	} {
		bad := req
		change(&bad)
		if err := s.checkLease(b.Resource.WatchdogUID, bad); !errors.Is(err, lifecycle.ErrDenied) {
			t.Fatalf("accepted mismatched lease %+v: %v", bad, err)
		}
	}
	if err := s.checkLease(b.Resource.AdapterUID, req); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("accepted wrong publisher: %v", err)
	}
	if _, err := f.service.RevokeBy(f.id, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.WatchdogLease(b.Resource.WatchdogUID, req, lease.DefaultTiming()); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("Gosung continued issuing after revocation: %v", err)
	}
	s.revoke(b.Scope)
	if err := s.verify(t.Context(), &b.InterruptedService); err != nil {
		t.Fatal(err)
	}
	if err := s.verify(t.Context(), &b.InterruptedService); err != nil {
		t.Fatal(err)
	}
	if err := s.checkLease(b.Resource.WatchdogUID, req); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("retired lease: %v", err)
	}
	if _, err := s.launch(t.Context(), b); err == nil {
		t.Fatal("retired launch reconnected")
	}
	if err := unrelated.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("unrelated process was affected: %v", err)
	}
	if k.spawns != 1 || k.creates != 1 {
		t.Fatalf("duplicate work: %d creates, %d spawns", k.creates, k.spawns)
	}
	restarted := &nativeSupervisor{cfg: s.cfg, kernel: k, boot: b.BootID}
	if err := restarted.startup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := restarted.verify(t.Context(), &b.InterruptedService); err != nil {
		t.Fatal(err)
	}
	confirmedNativeRun(t, s, nextBinding(b))
}

func TestNativeSupervisorFaultAndUnavailableProof(t *testing.T) {
	for _, reason := range []string{"watchdog", "termination", "missing inventory", "interrupted publisher"} {
		t.Run(reason, func(t *testing.T) {
			b := fixtureBinding()
			b.BootID, _ = (clock.Native{}).BootID()
			s, k, p := nativeFixture(t, b)
			if reason == "missing inventory" {
				if err := s.verify(t.Context(), &b.InterruptedService); err == nil {
					t.Fatal("missing inventory returned proof")
				}
				return
			}
			if reason == "interrupted publisher" {
				i, r, err := provisionRunInventory(k.dir, b, true)
				if err != nil {
					t.Fatal(err)
				}
				if err := i.setPublisher(r.ID, true); err != nil {
					t.Fatal(err)
				}
				if err := i.beginNative(r); err != nil {
					t.Fatal(err)
				}
				if err := s.startup(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				confirmedNativeRun(t, s, b)
				if reason == "watchdog" {
					p.fail <- errors.New("publisher interrupted")
					select {
					case <-s.active.done:
					case <-time.After(time.Second):
						t.Fatal("watchdog failure did not stop workload")
					}
				} else {
					k.mu.Lock()
					k.block = true
					k.mu.Unlock()
				}
			}
			for range 2 {
				if err := s.verify(t.Context(), &b.InterruptedService); err == nil {
					t.Fatalf("unsafe proof after %s", reason)
				}
			}
		})
	}
}

func TestNativeKernelRejectsReplacedAndChangedBootGroups(t *testing.T) {
	root := t.TempDir()
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	k := nativeKernel{root: dir}
	r := ChromeRun{ID: lease.NewToken(), Native: true, Binding: fixtureBinding()}
	path := filepath.Join(root, runGroup(r))
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "cgroup.events"), []byte("populated 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(path, "cgroup.kill")
	if err := os.WriteFile(marker, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	group, inode, err := k.group(r)
	if err != nil {
		t.Fatal(err)
	}
	group.Close()
	for _, secret := range []struct {
		inode uint64
		boot  string
	}{
		{0, r.Binding.BootID}, {inode + 1, r.Binding.BootID}, {inode, nextBoot},
	} {
		r.GroupInode = secret.inode
		if err := k.drain(t.Context(), r, secret.boot, nil, nil); err == nil {
			t.Fatal("unconfirmed scope accepted")
		}
		got, err := os.ReadFile(marker)
		if err != nil || string(got) != "untouched" {
			t.Fatalf("unconfirmed scope touched: %q, %v", got, err)
		}
	}
}

func TestNativeProfileAndSupervisorOwnership(t *testing.T) {
	path := protectedFixtureDir(t)
	want := []byte("synthetic study data")
	dataFile := filepath.Join(path, "study.txt")
	if err := os.WriteFile(dataFile, want, 0600); err != nil {
		t.Fatal(err)
	}
	open := func() (*os.File, error) {
		return lockNativeDirectory(path, uint32(os.Geteuid()), uint32(os.Getegid()), 0700)
	}
	first, err := open()
	if err != nil {
		t.Fatal(err)
	}
	if twice, err := open(); err == nil {
		twice.Close()
		first.Close()
		t.Fatal("second profile owner")
	}
	first.Close()
	second, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	got, err := os.ReadFile(dataFile)
	if err != nil || string(got) != string(want) {
		t.Fatalf("profile did not persist: %q, %v", got, err)
	}
}

func TestNativeOfflineWorkerSeccompSubprocess(t *testing.T) {
	if os.Getenv("GOSUNG_TEST_OFFLINE") == "1" {
		runtime.LockOSThread()
		if err := isolateWorkerThread(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for _, family := range []int{syscall.AF_INET, syscall.AF_INET6, syscall.AF_NETLINK} {
			fd, err := syscall.Socket(family, syscall.SOCK_STREAM, 0)
			if !errors.Is(err, syscall.EPERM) {
				if err == nil {
					syscall.Close(fd)
				}
				fmt.Fprintf(os.Stderr, "family %d: %v\n", family, err)
				os.Exit(3)
			}
		}
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(4)
		}
		if !errors.Is(syscall.Connect(fd, &syscall.SockaddrUnix{Name: "@gosung-offline-fixture"}), syscall.EPERM) {
			os.Exit(5)
		}
		syscall.Close(fd)
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNativeOfflineWorkerSeccompSubprocess$")
	cmd.Env = []string{"GOSUNG_TEST_OFFLINE=1"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("offline worker: %v, %s", err, out)
	}
}

type supervisorRecoveryFixture struct{ s *nativeSupervisor }

func (f supervisorRecoveryFixture) VerifyQuiescence(ctx context.Context, previous lifecycle.InterruptedService) error {
	return f.s.verify(ctx, &previous)
}

func TestNativeSupervisorWithPhase1Recovery(t *testing.T) {
	for _, mode := range []string{"same boot", "changed boot", "simultaneous interruption", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f := newRecoverySetup(t)
			b, old := f.bind(t, f.scope)
			s, k, _ := nativeFixture(t, b)
			i, r, err := provisionRunInventory(k.dir, b, true)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "simultaneous interruption" {
				if err := i.setPublisher(r.ID, true); err != nil {
					t.Fatal(err)
				}
				if err := i.beginNative(r); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.service.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "changed boot" {
				f.clock.Observation = clock.Observation{
					Wall: f.clock.Wall.Add(time.Minute), BootID: nextBoot,
					BootBefore: time.Minute, BootAfter: time.Minute,
				}
				s.boot = nextBoot
			}
			if err := s.startup(t.Context()); err != nil {
				t.Fatal(err)
			}
			var verifier lifecycle.InterruptionVerifier = supervisorRecoveryFixture{s}
			if mode == "unavailable" {
				verifier = NativeClient{Directory: filepath.Join(protectedFixtureDir(t), "offline")}
			}
			if mode == "changed boot" {
				f.service, err = lifecycle.OpenServiceWithBootRecovery(t.Context(), f.path, f.policy, f.clock, f.clock, verifier)
			} else {
				f.service, err = lifecycle.OpenServiceWithRecovery(t.Context(), f.path, f.policy, f.clock, verifier)
			}
			if f.service == nil {
				t.Fatal(err)
			}
			defer f.service.Close()
			if mode == "simultaneous interruption" || mode == "unavailable" {
				if f.service.State() == lifecycle.ServiceReady || err == nil {
					t.Fatalf("unsafe recovery: %s, %v", f.service.State(), err)
				}
				return
			}
			if err != nil || f.service.State() != lifecycle.ServiceReady {
				t.Fatalf("recovery: %s, %v", f.service.State(), err)
			}
			st, err := f.service.Inspect(f.id, f.id.Member, f.id.Resource)
			if err != nil || st.Session != lifecycle.SessionForfeited || !st.Deadline.Equal(f.status.Deadline) ||
				!st.RedeemedAt.Equal(f.status.RedeemedAt) {
				t.Fatalf("recovery altered session: %+v, %v", st, err)
			}
			replay := lease.Request{RunID: r.ID, Scope: b.Scope, Nonce: old.Nonce,
				Generation: old.Generation, Session: old.Session}
			if _, err := f.service.WatchdogLease(b.Resource.WatchdogUID, replay, lease.DefaultTiming()); !errors.Is(err, lifecycle.ErrDenied) {
				t.Fatalf("prior run could renew: %v", err)
			}
			if _, err := f.service.IssueEligible(f.id.Member, "other-resource"); !errors.Is(err, lifecycle.ErrDenied) {
				t.Fatalf("lost daily consumption: %v", err)
			}
		})
	}
}

func TestNativeSupervisorPublisherCrashSubprocess(t *testing.T) {
	if dir := os.Getenv("GOSUNG_CRASH_NATIVE"); dir != "" {
		b := fixtureBinding()
		i, run, err := provisionRunInventory(dir, b, true)
		if err == nil {
			err = i.setPublisher(run.ID, true)
		}
		if err == nil {
			err = i.beginNative(run)
		}
		if err == nil {
			_, err = i.pinNative(run, 1234)
		}
		if err == nil {
			err = os.WriteFile(dir+".ready", []byte("ready"), 0600)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	b := fixtureBinding()
	s, k, _ := nativeFixture(t, b)
	cmd := exec.Command(os.Args[0], "-test.run=^TestNativeSupervisorPublisherCrashSubprocess$")
	cmd.Env = []string{"GOSUNG_CRASH_NATIVE=" + k.dir}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	until := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(k.dir + ".ready"); err == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal("subprocess did not complete protected publication")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("lost expected SIGKILL")
	}
	if err := s.startup(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.verify(t.Context(), &b.InterruptedService); err == nil {
			t.Fatal("worker crash lost pending publisher evidence")
		}
	}
	record := readFixtureRun(t, &RunInventory{path: k.dir})
	if !record.PublisherOpen || record.RevocationEvent == 0 || record.Run.GroupInode != 1234 {
		t.Fatalf("fault provenance or scoped identity was lost: %+v", record)
	}
}

func TestNativeSupervisorAuthenticatedControl(t *testing.T) {
	b := fixtureBinding()
	s, _, _ := nativeFixture(t, b)
	dir := protectedFixtureDir(t)
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	s.cfg.GosungUID = uid
	listener, err := ipc.ListenSupervisorSocket(dir, supervisorSocket, uint32(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, listener) }()
	defer func() {
		cancel()
		_ = listener.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	exchange := func(expected uint32, request nativeRequest) (nativeReply, error) {
		request.Version = unixwire.Version
		raw, err := unixwire.Exchange(ctx, dir, supervisorSocket, 0660, expected, request)
		var reply nativeReply
		if err == nil && !canonicalNative(raw, &reply) {
			err = unixwire.ErrInvalid
		}
		return reply, err
	}
	if _, err := exchange(uid+1, nativeRequest{Op: "launch", Binding: &b}); err == nil {
		t.Fatal("client accepted a mismatched server identity")
	}
	if reply, err := exchange(uid, nativeRequest{Op: "verify", Previous: &b.InterruptedService}); err != nil || reply.OK {
		t.Fatalf("missing inventory falsely certified: %+v, %v", reply, err)
	}
	if reply, err := exchange(uid, nativeRequest{Op: "verify", Previous: &b.InterruptedService, Binding: &b}); err != nil || reply.OK {
		t.Fatalf("unexpected result for mixed operation: %+v, %v", reply, err)
	}
}

// Reopening a fenced installation never takes the original enrollment path.
func TestInertRepeatedRecoveryCannotAuthorizeConsumedDay(t *testing.T) {
	f := newRecoverySetup(t)
	binding, permit := f.bind(t, f.scope)
	supervisor, kernel, _ := nativeFixture(t, binding)
	_, run, err := provisionRunInventory(kernel.dir, binding, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.Close(); err != nil {
		t.Fatal(err)
	}
	request := lease.Request{RunID: run.ID, Scope: f.scope, Nonce: permit.Nonce,
		Generation: permit.Generation, Session: permit.Session}
	for attempt := range 3 {
		if err := supervisor.startup(t.Context()); err != nil {
			t.Fatal(err)
		}
		reopened, err := lifecycle.OpenServiceWithRecovery(t.Context(), f.path, f.policy, f.clock,
			supervisorRecoveryFixture{supervisor})
		if reopened == nil {
			t.Fatalf("reopen %d: %v", attempt, err)
		}
		if attempt == 0 {
			status, statusErr := reopened.Inspect(f.id, f.id.Member, f.id.Resource)
			if err != nil || statusErr != nil || status.Session != lifecycle.SessionForfeited ||
				!status.RedeemedAt.Equal(f.status.RedeemedAt) || !status.Deadline.Equal(f.status.Deadline) {
				reopened.Close()
				t.Fatalf("initial interruption recovery changed the original reward: %+v %v %v", status, statusErr, err)
			}
		}
		_, issueErr := reopened.IssueEligible(f.id.Member, "other-resource")
		_, leaseErr := reopened.WatchdogLease(f.resource.WatchdogUID, request, lease.DefaultTiming())
		_, bindErr := reopened.BindWorkload(f.scope)
		closeErr := reopened.Close()
		if issueErr == nil || leaseErr == nil || bindErr == nil || closeErr != nil {
			t.Fatalf("reopen %d advanced authorization: issue=%v lease=%v bind=%v close=%v",
				attempt, issueErr, leaseErr, bindErr, closeErr)
		}
	}
}
