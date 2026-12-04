//go:build linux && amd64 && cgo

package inert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"gosung/internal/lease"
)

type witnessParticipant struct {
	conn    *net.UnixConn
	handle  *os.File
	process Process
	scope   *fixtureScope
	release *os.File
	done    <-chan error
}

func TestIndependentPublisherBinding(t *testing.T) {
	b := witnessBinding{Run: testRun(t)}
	want := b.digest()
	for _, change := range []func(*witnessBinding){
		func(b *witnessBinding) { b.Run.Boot = "other" }, func(b *witnessBinding) { b.Run.ID = lease.NewToken() },
		func(b *witnessBinding) { b.Run.Generation = lease.NewToken() }, func(b *witnessBinding) { b.Run.Invocation = lease.NewToken() },
		func(b *witnessBinding) { b.WorkloadInvocation = lease.NewToken() }, func(b *witnessBinding) { b.WatchdogInvocation = lease.NewToken() },
		func(b *witnessBinding) { b.Publisher.Start = "different" }, func(b *witnessBinding) { b.Observer.PID++ },
		func(b *witnessBinding) { b.Events[1].Inode++ }, func(b *witnessBinding) { b.Pipe.Inode++ },
	} {
		other := b
		change(&other)
		if other.digest() == want {
			t.Fatal("identity substitution preserved receipt binding")
		}
	}
	for _, n := range []int{0, 5, 7} {
		if _, err := validateWitnessFiles(b, make([]*os.File, n)); err == nil {
			t.Fatal("accepted descriptor count", n)
		}
	}
}

func TestIndependentPublisherWitness(t *testing.T) {
	if os.Getenv(witnessOpt) != "1" {
		t.Skip("explicit native user-manager and delegated-cgroup fixture")
	}
	end := time.Now().Add(40 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	m, root := fixturePreflight(t, ctx)
	exe, err := os.Executable()
	fixtureOK(t, err)
	dir, err := os.MkdirTemp("/workspaces/neluk/.staging/g2/tmp", "iw-")
	fixtureOK(t, err)
	t.Log("private custody record and helper logs", dir)
	listener := fixtureListener(t, filepath.Join(dir, "control"), end)
	actuator := fixtureListener(t, filepath.Join(dir, "actuator"), end)
	defer actuator.Close() // inert endpoint with no request handler
	stem := "giw-" + lease.NewToken()
	bus := fmt.Sprintf("/run/user/%d/bus", os.Getuid())
	start := func(role string, scoped bool) witnessParticipant {
		t.Helper()
		unit := stem + "-" + role + ".scope"
		childRole := role
		args := []string{exe, "-test.run=^TestIndependentPublisherProcess$", "-test.timeout=55s"}
		if scoped {
			args = append([]string{"/usr/bin/systemd-run", "--user", "--scope", "--collect", "--slice=app.slice", "--unit=" + unit, "--property=Delegate=yes", "--"}, args...)
			if role != "supervisor" {
				childRole = "holder"
			}
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(append([]string{}, m.env...), witnessOpt+"=1", "IW_DIR="+dir, "IW_END="+end.Format(time.RFC3339Nano), "IW_PARENT="+strconv.Itoa(os.Getpid()),
			"IW_ROLE="+childRole, "IW_MEMBER="+role, "IW_UNIT="+unit, "GORACE=atexit_sleep_ms=0", "GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=2")
		r, w, err := os.Pipe()
		fixtureOK(t, err)
		t.Cleanup(func() { w.Close() })
		cmd.Stdin = r
		var original int = -1
		cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &original}
		done := startFixture(t, dir, cmd, role)
		r.Close()
		if original < 0 {
			t.Fatal("spawn returned no pidfd")
		}
		spawn := os.NewFile(uintptr(original), "original-child")
		t.Cleanup(func() { spawn.Close() })
		conn := acceptFixture(t, listener, end)
		f, _, p := witnessPeer(t, conn)
		fixtureOK(t, fixtureExpect(conn, role))
		h := witnessParticipant{conn: conn, handle: f, process: p, release: w, done: done}
		if scoped {
			s := openFixtureScope(t, ctx, m, root, unit)
			h.scope = &s
			want := s.stamp.Path
			if childRole == "holder" {
				want += "/original"
			}
			_, err := requireFixtureMember(f, want)
			fixtureOK(t, err)
			id, err := lookupManager(bus, f, false)
			fixtureOK(t, err)
			if id.Unit != unit || id.Invocation != s.stamp.Invocation {
				t.Fatal("manager identity mismatch", id)
			}
		} else {
			sp, err := ObserveProcess(spawn)
			fixtureOK(t, err)
			if p != sp {
				t.Fatal("peer differs from original child")
			}
		}
		return h
	}
	work := start("workload", true)
	pub := start("watchdog", true)
	sup := start("supervisor", true)
	by := start("bystander", false)
	observer := start("observer", false)
	b := witnessBinding{Run: testRun(t), Supervisor: sup.process, Publisher: pub.process, Observer: observer.process, Workload: work.process,
		SupervisorUnit: sup.scope.unit, WatchdogUnit: pub.scope.unit, WorkloadUnit: work.scope.unit, WatchdogInvocation: pub.scope.stamp.Invocation, WorkloadInvocation: work.scope.stamp.Invocation}
	b.Run.Invocation = sup.scope.stamp.Invocation
	reader, writer, err := os.Pipe()
	fixtureOK(t, err)
	defer reader.Close()
	defer writer.Close()
	held, err := dup(writer)
	fixtureOK(t, err)
	defer held.Close()
	b.Pipe = pin(t, reader)
	enrollment := []*os.File{pub.handle, reader}
	for i, h := range []witnessParticipant{work, pub} {
		d, err := openAt(h.scope.dir, "original", syscall.O_RDONLY|syscall.O_DIRECTORY, true)
		fixtureOK(t, err)
		defer d.Close()
		b.Leaves[i] = pin(t, d)
		g := Cgroup{dir: d, pin: b.Leaves[i], run: b.Run}
		ev, err := g.control("cgroup.events", syscall.O_RDONLY)
		fixtureOK(t, err)
		defer ev.Close()
		b.Events[i] = pin(t, ev)
		enrollment = append(enrollment, d, ev)
		// Positive access control for the observer's O_WRONLY negative probe.
		probe, err := g.control("cgroup.procs", syscall.O_WRONLY)
		fixtureOK(t, err)
		probe.Close()
	}
	// Exercise the validator against real kernel objects before enrollment.
	for _, swap := range [][2]int{{0, 1}, {2, 4}, {3, 5}, {2, 3}} {
		other := append([]*os.File{}, enrollment...)
		other[swap[0]], other[swap[1]] = other[swap[1]], other[swap[0]]
		if unexpected, e := validateWitnessFiles(b, other); e == nil {
			unexpected.Close()
			t.Fatal("accepted reordered descriptors", swap)
		}
	}
	wrong := append([]*os.File{}, enrollment...)
	wrong[0] = by.handle
	if unexpected, e := validateWitnessFiles(b, wrong); e == nil {
		unexpected.Close()
		t.Fatal("accepted bystander pidfd")
	}
	state, err := os.Open(dir)
	fixtureOK(t, err)
	defer state.Close()
	stateID := pin(t, state)
	fixtureOK(t, syscall.Mkdirat(int(state.Fd()), "worker", 0700))
	worker, err := openAt(state, "worker", syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	fixtureOK(t, err)
	defer worker.Close()
	workerID := pin(t, worker)
	acquire := func(run Run) (*Profile, error) {
		return AcquireProfile(state, state, stateID, workerID, uint32(os.Getuid()), uint32(os.Getgid()), run)
	}
	profile, err := acquire(b.Run)
	fixtureOK(t, err)
	defer profile.dir.Close()
	defer profile.state.Close()
	marker := profile.marker
	path := filepath.Join(dir, custodyFile)
	before, err := os.ReadFile(path)
	fixtureOK(t, err)
	markerProbe, err := os.OpenFile(path, os.O_WRONLY, 0)
	fixtureOK(t, err)
	markerProbe.Close()
	fixtureOK(t, syscall.Kill(sup.process.PID, 0))
	t.Logf("original run=%+v workload=%+v watchdog/publisher=%+v observer=%d bystander=%d pipe=%+v leaves=%+v events=%+v", b.Run, b.Workload, b.Publisher, b.Observer.PID, by.process.PID, b.Pipe, b.Leaves, b.Events)
	fixtureOK(t, passCredentials(observer.conn))
	for _, h := range []witnessParticipant{pub, sup, observer} {
		fixtureOK(t, fixtureJSON(h.conn, b))
	}
	fixtureOK(t, fixtureJSON(sup.conn, "custody-source", append(enrollment, writer)...))
	fixtureOK(t, writer.Close())
	ack, err := witnessReceipt(observer.conn, b.Observer)
	fixtureOK(t, err)
	if ack.Kind != "custody" || ack.Binding != b.digest() || !lease.ValidToken(ack.Challenge) {
		t.Fatal("custody acknowledgment mismatch", ack)
	}
	fixtureOK(t, expectWitnessPacket(sup.conn, ack))
	t.Log("observer TSYNC restrictions: signal 0 and pidfd signal 0 denied; manager and inert actuator connect denied; writable profile.active, cgroup.procs and relative cgroup.kill opens denied; receipt of further rights denied")
	t.Logf("six ordered descriptors authenticated; positive observer custody, challenge=%s", ack.Challenge)
	fixtureOK(t, fixtureJSON(sup.conn, "transfer"))
	fixtureOK(t, fixtureExpect(pub.conn, "writer-received"))
	t.Log("publisher authenticated and accepted its writer")
	_, _, errno := syscall.Syscall6(424, sup.handle.Fd(), uintptr(syscall.SIGKILL), 0, 0, 0, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	fixtureOK(t, waitFixture(ctx, func() (bool, error) { return pollExit(sup.handle) }))
	t.Log("original supervisor pidfd exited")
	fixtureOK(t, fixtureJSON(pub.conn, "finish"))
	fixtureOK(t, waitFixture(ctx, func() (bool, error) { return pollExit(pub.handle) }))
	fixtureOK(t, fixtureJSON(work.conn, "finish"))
	if packet, err := witnessReceipt(observer.conn, b.Observer); err != nil || packet != ack.with("writer-held") {
		t.Fatalf("writer-held receipt %+v: %v", packet, err)
	}
	// The observer has sampled original publisher exit and recursive zero on
	// both pins. Give it an opportunity to emit a premature terminal report.
	fixtureOK(t, observer.conn.SetReadDeadline(time.Now().Add(175*time.Millisecond)))
	var packet [1024]byte
	n, err := observer.conn.Read(packet[:])
	var timeout net.Error
	if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("early observation %q: %v", packet[:n], err)
	}
	fixtureOK(t, observer.conn.SetDeadline(end))
	mask, err := pollEvents(reader, 0)
	fixtureOK(t, err)
	if mask != 0 {
		t.Fatal("original reader already hung up")
	}
	t.Log("original publisher exited; both pinned cgroup.events empty; controlled writer open, HUP absent, no terminal report")
	fixtureOK(t, held.Close())
	if packet, err := witnessReceipt(observer.conn, b.Observer); err != nil || packet != ack.with("observed-terminal") {
		t.Fatalf("observed-terminal receipt %+v: %v", packet, err)
	}
	mask, err = pollEvents(reader, 0)
	fixtureOK(t, err)
	if mask != 16 {
		t.Fatal("missing independent POLLHUP", mask)
	}
	t.Log("final writer closed; original reader POLLHUP; authenticated observation-only terminal report")
	alive, err := ObserveProcess(by.handle)
	fixtureOK(t, err)
	if alive != by.process {
		t.Fatal("bystander identity changed")
	}
	next := testRun(t)
	// Even after loss of the last flock holder the durable predecessor
	// record must still refuse the production acquire path.
	fixtureOK(t, profile.dir.Close())
	reacquired, err := acquire(next)
	if reacquired != nil {
		reacquired.dir.Close()
		reacquired.state.Close()
	}
	if !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("successor custody fence: %v", err)
	}
	file, err := openAt(state, custodyFile, syscall.O_RDONLY, true)
	fixtureOK(t, err)
	defer file.Close()
	after, err := io.ReadAll(file)
	fixtureOK(t, err)
	if pin(t, file) != marker || !bytes.Equal(after, before) {
		t.Fatal("predecessor marker changed")
	}
	t.Logf("bystander pidfd still live; predecessor marker %+v retained; successor AcquireProfile denied EEXIST", marker)
	fixtureOK(t, fixtureJSON(by.conn, "finish"))
	for _, h := range []witnessParticipant{work, pub, sup, observer, by} {
		h.release.Close()
		err := awaitFixtureProcess(ctx, h.done)
		if h.process != sup.process {
			fixtureOK(t, err)
		} else if err == nil {
			t.Fatal("supervisor unexpectedly exited normally")
		}
		exited, err := pollExit(h.handle)
		fixtureOK(t, err)
		if !exited {
			t.Fatal("fixture peer still alive", h.process)
		}
		if h.scope != nil {
			fixtureOK(t, fixtureGone(ctx, *h.scope))
		}
	}
	fixtureOK(t, listener.Close())
	fixtureOK(t, actuator.Close())
	for _, name := range []string{"control", "enroll", "publish", "actuator"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fixture socket remains: %s (%v)", name, err)
		}
	}
	t.Log("four fixture socket paths absent; private logs and original custody record retained")
	t.Log("all five original participant pidfds exited; three original delegated scopes gone")
}
