//go:build linux && amd64 && cgo

package inert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"gosung/internal/lease"
)

const queuedOptIn = "GOSUNG_RUN_QUEUED_SUCCESSOR_RACE"
const queuedHelper = "GOSUNG_QUEUED_SUCCESSOR_HELPER"
const queuedConfigKey = "GOSUNG_QUEUED_SUCCESSOR_CONFIG"

type queuedConfig struct {
	Host, Stem, Holders, Control string
	Deadline                     time.Time
}

type queuedPlan struct {
	NativeOnly bool
	Launch     launchClaim
	Stop       stopClaim
	Unit, Leaf string
}

type queuedResult struct {
	Verdict string
	Label   string
	Detail  string
	PID     int
}

type queuedRuntime struct {
	t        *testing.T
	ctx      context.Context
	manager  fixtureManager
	root     *os.File
	dir, exe string
	cfg      queuedConfig
}

func queuedEnvironment(role string, cfg queuedConfig) []string {
	body, _ := json.Marshal(cfg)
	return []string{queuedOptIn + "=1", queuedHelper + "=" + role, queuedConfigKey + "=" + string(body), "GORACE=atexit_sleep_ms=0"}
}

func queuedArgs(exe string) []string {
	return []string{exe, "-test.run=^TestQueuedSuccessorProcess$", "-test.timeout=90s"}
}

func (q queuedRuntime) command(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	q.t.Logf("user-manager command: %q", args)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = q.manager.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%q: %w: %s", args, err, out)
	}
	return out, nil
}

func (q queuedRuntime) ctl(ctx context.Context, args ...string) ([]byte, error) {
	return q.command(ctx, append([]string{"/usr/bin/systemctl", "--user", "--no-pager"}, args...)...)
}

func (q queuedRuntime) socketName() string { return q.cfg.Stem + ".socket" }
func (q queuedRuntime) template() string   { return q.cfg.Stem + "@.service" }
func (q queuedRuntime) successor() string  { return q.cfg.Stem + "-successor.service" }

func queuedRuntimeLink(path string) string {
	return fmt.Sprintf("/run/user/%d/systemd/user/%s", os.Getuid(), filepath.Base(path))
}

func linkedFixture(path string) bool {
	target, err := os.Readlink(queuedRuntimeLink(path))
	return err == nil && target == path
}

func fixtureFragment(reported, path string) bool {
	return linkedFixture(path) && (reported == path || reported == queuedRuntimeLink(path))
}

func (q queuedRuntime) installSocket(address string) {
	t := q.t
	socket := filepath.Join(q.dir, q.socketName())
	template := filepath.Join(q.dir, q.template())
	fixtureOK(t, os.WriteFile(socket, []byte(fmt.Sprintf(
		"[Unit]\nDescription=Gosung disposable queued stop socket\n[Socket]\nListenSequentialPacket=%s\nAccept=yes\nMaxConnections=1\nSocketMode=0600\nRemoveOnStop=yes\n",
		address)), 0600))
	environment := queuedEnvironment("actuator", q.cfg)
	args := queuedArgs(q.exe)
	var service strings.Builder
	fmt.Fprintf(&service, "[Unit]\nDescription=Gosung disposable queued stop handler\nBefore=%s\nRefuseManualStart=yes\n", q.successor())
	fmt.Fprintf(&service, "[Service]\nType=oneshot\nSlice=app.slice\nStandardInput=socket\nStandardOutput=null\nStandardError=journal\nNoNewPrivileges=yes\nTimeoutStartSec=70s\n")
	for _, env := range environment {
		fmt.Fprintf(&service, "Environment=%q\n", env)
	}
	fmt.Fprintf(&service, "ExecStart=%q %s\n", args[0], strings.Join(args[1:], " "))
	fixtureOK(t, os.WriteFile(template, []byte(service.String()), 0600))

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		props, err := q.manager.properties(ctx, true, q.socketName(), "Id,FragmentPath,LoadState,ActiveState")
		if err != nil || (props["LoadState"] != "not-found" &&
			(props["Id"] != q.socketName() || !fixtureFragment(props["FragmentPath"], socket))) {
			t.Errorf("preserved socket with uncertain custody: %v %v", props, err)
			return
		}
		if props["ActiveState"] != "inactive" {
			out, err := q.ctl(ctx, "stop", "--", q.socketName())
			if err != nil {
				t.Errorf("preserved fixture after socket stop failed: %v %s", err, out)
				return
			}
		}
		for _, path := range []string{socket, template} {
			link := queuedRuntimeLink(path)
			if !linkedFixture(path) {
				if _, err := os.Lstat(link); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("preserved unexpected runtime link %s", link)
				}
				continue
			}
			if err := os.Remove(link); err != nil {
				t.Error(err)
			}
		}
		_, err = q.ctl(ctx, "daemon-reload")
		if err != nil {
			t.Error(err)
		}
		out, err := q.ctl(ctx, "list-units", "--all", "--no-legend", "--plain", q.cfg.Stem+"*")
		t.Logf("final fixture unit inventory: %q err=%v", out, err)
		if err != nil || len(strings.TrimSpace(string(out))) != 0 {
			t.Errorf("preserved unresolved fixture units: %q, %v", out, err)
		}
		if _, err := os.Lstat(address); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("fixture socket path not collected: %s (%v)", address, err)
		}
	})
	_, err := q.ctl(q.ctx, "link", "--runtime", socket, template)
	fixtureOK(t, err)
	_, err = q.ctl(q.ctx, "daemon-reload")
	fixtureOK(t, err)
	_, err = q.ctl(q.ctx, "start", "--", q.socketName())
	fixtureOK(t, err)
	props, err := q.socketProps()
	fixtureOK(t, err)
	if props["Accept"] != "yes" || props["MaxConnections"] != "1" || props["NConnections"] != "0" ||
		!fixtureFragment(props["FragmentPath"], socket) || props["ActiveState"] != "active" {
		t.Fatalf("unexpected socket properties: %v", props)
	}
	t.Logf("effective socket settings: %v", props)
}

func (q queuedRuntime) socketProps() (map[string]string, error) {
	return q.manager.properties(q.ctx, true, q.socketName(),
		"Accept,MaxConnections,NConnections,NAccepted,NRefused,FragmentPath,ActiveState")
}

func (q queuedRuntime) runHolder(role, unit string, successor bool) <-chan error {
	args := []string{"--user", "--unit=" + unit, "--slice=app.slice", "--property=Delegate=yes", "--property=CollectMode=inactive-or-failed"}
	env := queuedEnvironment(role, q.cfg)
	if successor {
		args = append(args, "--no-block", "--property=Type=exec")
		for _, item := range env {
			args = append(args, "--setenv="+item)
		}
	} else {
		args = append(args, "--scope")
	}
	args = append(append(args, "--"), queuedArgs(q.exe)...)
	q.t.Logf("holder start: %q", args)
	cmd := exec.Command("/usr/bin/systemd-run", args...)
	cmd.Env = append(slices.Clone(q.manager.env), env...)
	return startFixture(q.t, q.dir, cmd, role)
}

type queuedHolder struct {
	scope fixtureScope
	conn  *net.UnixConn
	fd    *os.File
	dir   *os.File
	leaf  *Cgroup
	plan  queuedPlan
}

func (q queuedRuntime) receiveHolder(l *net.UnixListener, role, unit string, workload bool) queuedHolder {
	t := q.t
	conn := acceptFixture(t, l, q.cfg.Deadline)
	scope := openFixtureScope(t, q.ctx, q.manager, q.root, unit)
	pidfd := fixturePeer(t, conn, scope.stamp.Path, role)
	h := queuedHolder{scope: scope, conn: conn, fd: pidfd, dir: scope.dir}
	props, err := q.manager.properties(q.ctx, true, unit, "Id,InvocationID,FragmentPath,Transient")
	fixtureOK(t, err)
	expected := fmt.Sprintf("/run/user/%d/systemd/transient/%s", os.Getuid(), unit)
	if props["Id"] != unit || props["InvocationID"] != scope.stamp.Invocation ||
		props["Transient"] != "yes" || props["FragmentPath"] != expected {
		t.Fatalf("unexpected transient unit fragment: %v", props)
	}
	generated, err := os.ReadFile(expected)
	fixtureOK(t, err)
	fixtureOK(t, os.WriteFile(filepath.Join(q.dir, unit+".observed"), generated, 0600))
	if !workload {
		return h
	}
	fixtureOK(t, syscall.Mkdirat(int(scope.dir.Fd()), workloadLeaf, 0755))
	dir, err := openAt(scope.dir, workloadLeaf, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	fixtureOK(t, err)
	t.Cleanup(func() { dir.Close() })
	run := testRun(t)
	h.leaf = &Cgroup{dir: dir, pin: pin(t, dir), run: run}
	fixtureOK(t, fixtureJSON(conn, fixturePlacement{scope.stamp.ID, h.leaf.pin}))
	var payload string
	fds, err := fixtureReceived(conn, 1, &payload, nil)
	fixtureOK(t, err)
	h.fd, h.dir = fds[0], dir
	t.Cleanup(func() { h.fd.Close() })
	leafPath := scope.stamp.Path + "/" + workloadLeaf
	pid, err := requireFixtureMember(h.fd, leafPath)
	fixtureOK(t, err)
	if payload != role {
		t.Fatal("workload handoff did not match role")
	}
	id, err := lookupManager(q.cfg.Host, h.fd, false)
	fixtureOK(t, err)
	if id.Unit != unit || id.Invocation != scope.stamp.Invocation {
		t.Fatalf("PID 1 user-manager lookup did not match original workload pidfd: %+v", id)
	}
	metadata, err := h.leaf.control("cgroup.kill", oPath)
	fixtureOK(t, err)
	defer metadata.Close()
	h.plan = queuedPlan{
		Launch: launchClaim{Run: run, Supervisor: lease.NewToken(), Watchdog: lease.NewToken(), Chrome: id.Invocation,
			Limits: WatchLimits{BootDeadline: time.Minute, WallDeadline: q.cfg.Deadline, Heartbeat: time.Second}},
		Stop: stopClaim{Run: run, Invocation: id.Invocation, Slice: scope.stamp.ID, Leaf: h.leaf.pin, Kill: pin(t, metadata)},
		Unit: unit, Leaf: leafPath,
	}
	if !h.plan.Stop.matches(h.plan.Launch, gateRoles[1]) {
		t.Fatal("fixture failed to form matching launch and stop records")
	}
	t.Logf("enrolled %s pidfd PID=%d run=%+v invocation=%s slice=%+v leaf=%+v kill=%+v",
		role, pid, run, id.Invocation, h.plan.Stop.Slice, h.plan.Stop.Leaf, h.plan.Stop.Kill)
	return h
}

func (q queuedRuntime) delegatedKill(h queuedHolder) {
	t := q.t
	control, err := h.leaf.control("cgroup.kill", oPath)
	fixtureOK(t, err)
	defer control.Close()
	fixtureOK(t, verifyCgroup(control, h.plan.Stop.Kill))
	fixtureOK(t, h.scope.kill(q.ctx, h.leaf, h.fd))
	t.Logf("separate delegated cgroup.kill write: unit=%s invocation=%s leaf=%+v control=%+v",
		h.scope.unit, h.scope.stamp.Invocation, h.plan.Stop.Leaf, h.plan.Stop.Kill)
}

func (q queuedRuntime) releaseHolder(h queuedHolder) {
	t := q.t
	current, err := h.scope.current(q.ctx)
	fixtureOK(t, err)
	if current != h.scope.stamp {
		t.Fatal("preserved holder after scope identity changed")
	}
	if h.leaf != nil {
		fixtureOK(t, fixtureAction(h.scope.stamp, h.leaf.pin, func() (fixtureStamp, Identity, error) {
			return h.scope.observeLeaf(q.ctx, h.leaf)
		}, func() error {
			empty, err := h.leaf.Empty()
			if err != nil || !empty {
				return fmt.Errorf("%w: workload cleanup requires recursive zero: %v", ErrUnverified, err)
			}
			return unlink(h.scope.dir, workloadLeaf, true)
		}))
	}
	fixtureOK(t, fixtureJSON(h.conn, "release"))
	fixtureOK(t, fixtureGone(q.ctx, h.scope))
	t.Logf("collected original cgroup for %s", h.scope.unit)
}

type queuedExchange struct {
	pipe, handler *net.UnixConn
	unit          string
}

func (q queuedRuntime) activate(listener *net.UnixListener, address string) queuedExchange {
	t := q.t
	client := fixtureDial(t, address, q.cfg.Deadline)
	handler := acceptFixture(t, listener, q.cfg.Deadline)
	pidfd, creds, err := Peer(handler)
	fixtureOK(t, err)
	defer pidfd.Close()
	id, err := lookupManager(q.cfg.Host, pidfd, true)
	fixtureOK(t, err)
	if !strings.HasPrefix(id.Unit, q.cfg.Stem+"@") || !strings.HasSuffix(id.Unit, ".service") ||
		creds.Uid != uint32(os.Getuid()) || id.MainPID != uint32(creds.Pid) {
		t.Fatalf("unexpected socket-activated handler identity: %+v %+v", id, creds)
	}
	props, err := q.manager.properties(q.ctx, true, id.Unit, "InvocationID,FragmentPath,Before,Type")
	fixtureOK(t, err)
	if props["InvocationID"] != id.Invocation || !fixtureFragment(props["FragmentPath"], filepath.Join(q.dir, q.template())) ||
		props["Type"] != "oneshot" || !slices.Contains(strings.Fields(props["Before"]), q.successor()) {
		t.Fatalf("handler identity or ordering mismatch: %v", props)
	}
	fixtureOK(t, fixtureExpect(handler, "accepted-at-barrier"))
	t.Logf("accepted handler at barrier: unit=%s pidfd PID=%d invocation=%s", id.Unit, id.MainPID, id.Invocation)
	return queuedExchange{client, handler, id.Unit}
}

func (q queuedRuntime) evaluate(x queuedExchange, plan queuedPlan, packet stopClaim, original *os.File) queuedResult {
	t := q.t
	fixtureOK(t, fixtureJSON(x.handler, plan))
	if !plan.NativeOnly {
		var challenge [8]byte
		n, _, flags, _, err := x.pipe.ReadMsgUnix(challenge[:], nil)
		fixtureOK(t, err)
		if n != 1 || challenge[0] != 1 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
			t.Fatal("missing production-format one-byte challenge")
		}
		fixtureOK(t, fixtureJSON(x.pipe, packet, original))
	}
	var result queuedResult
	fixtureOK(t, fixtureRead(x.handler, &result))
	t.Logf("handler decision %s: %+v", x.unit, result)
	return result
}

func (q queuedRuntime) finish(x queuedExchange) {
	t := q.t
	fixtureOK(t, fixtureJSON(x.handler, "finish"))
	x.handler.Close()
	x.pipe.Close()
	fixtureOK(t, waitFixture(q.ctx, func() (bool, error) {
		props, err := q.socketProps()
		return props["NConnections"] == "0", err
	}))
}

func (q queuedRuntime) concurrentClients(address string, active queuedExchange) {
	t := q.t
	before, err := q.socketProps()
	fixtureOK(t, err)
	if before["NConnections"] != "1" {
		t.Fatalf("expected one accepted handler: %v", before)
	}
	outcomes := make(chan error, 2)
	for range 2 {
		go func() {
			conn, err := (&net.Dialer{}).DialContext(q.ctx, "unixpacket", address)
			if err != nil {
				outcomes <- err
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(q.cfg.Deadline)
			var data [1]byte
			n, err := conn.Read(data[:])
			if n == 0 && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
				outcomes <- nil
				return
			}
			outcomes <- fmt.Errorf("expected refused connection without challenge, n=%d err=%v", n, err)
		}()
	}
	for range 2 {
		select {
		case err := <-outcomes:
			fixtureOK(t, err)
		case <-q.ctx.Done():
			t.Fatal(q.ctx.Err())
		}
	}
	after, err := q.socketProps()
	fixtureOK(t, err)
	if after["NConnections"] != "1" || after["NAccepted"] != before["NAccepted"] {
		t.Fatalf("MaxConnections=1 accepted extra handler while %s was held: before=%v after=%v", active.unit, before, after)
	}
	oldRefusals, err := strconv.Atoi(before["NRefused"])
	fixtureOK(t, err)
	refusals, err := strconv.Atoi(after["NRefused"])
	fixtureOK(t, err)
	if refusals-oldRefusals != 2 {
		t.Fatalf("socket did not account for the two refused connections: before=%v after=%v", before, after)
	}
	t.Logf("MaxConnections=1 refused two concurrent clients before a challenge: before=%v after=%v", before, after)
}

func queuedStartState(jobs []byte, unit string) string {
	for _, row := range strings.Split(string(jobs), "\n") {
		fields := strings.Fields(row)
		if len(fields) >= 4 && fields[1] == unit && fields[2] == "start" {
			return fields[3]
		}
	}
	return ""
}

func TestQueuedSuccessorRace(t *testing.T) {
	if os.Getenv(queuedOptIn) != "1" {
		t.Skip("set " + queuedOptIn + "=1 for the delegated user-manager race")
	}
	limit := time.Now().Add(55 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), limit)
	defer cancel()
	manager, root := fixturePreflight(t, ctx)
	dir, err := os.MkdirTemp("/workspaces/neluk/.staging/g2/tmp", "gqr-")
	fixtureOK(t, err)
	t.Logf("queued race runtime units and transcripts: %s", dir)
	exe, err := os.Executable()
	fixtureOK(t, err)
	cfg := queuedConfig{Host: fmt.Sprintf("/run/user/%d/bus", os.Getuid()), Stem: "gsq-" + lease.NewToken(),
		Holders: filepath.Join(dir, "holders"), Control: filepath.Join(dir, "control"), Deadline: limit}
	q := queuedRuntime{t, ctx, manager, root, dir, exe, cfg}
	address := filepath.Join(dir, "stop")
	q.installSocket(address)
	holders := fixtureListener(t, cfg.Holders, limit)
	control := fixtureListener(t, cfg.Control, limit)
	witness, witnessDone := startQueuedWitness(t, q)

	byUnit, oldUnit := cfg.Stem+"-bystander.scope", cfg.Stem+"-predecessor.scope"
	byDone := q.runHolder("bystander", byUnit, false)
	by := q.receiveHolder(holders, "bystander", byUnit, false)
	enrollQueuedWitness(t, witness, "bystander", by, by.scope.stamp.Path)
	oldDone := q.runHolder("predecessor", oldUnit, false)
	old := q.receiveHolder(holders, "predecessor", oldUnit, true)
	enrollQueuedWitness(t, witness, "predecessor", old, old.plan.Leaf)

	probe := q.activate(control, address)
	result := q.evaluate(probe, queuedPlan{NativeOnly: true}, stopClaim{}, nil)
	if result.Verdict != "native-entry-refused" {
		t.Fatalf("expected unchanged production entry to fail closed: %+v", result)
	}
	q.finish(probe)
	assertQueuedObservation(t, ctx, witness, "strict production entry", false, false)

	t.Log("A: delay predecessor handler and queue successor")
	first := q.activate(control, address)
	successorStarted := q.runHolder("successor", q.successor(), true)
	fixtureOK(t, awaitFixtureProcess(ctx, successorStarted))
	jobs, err := q.ctl(ctx, "list-jobs", "--no-legend", "--plain", first.unit, q.successor())
	fixtureOK(t, err)
	if queuedStartState(jobs, q.successor()) != "waiting" || queuedStartState(jobs, first.unit) != "running" {
		t.Fatalf("successor start was not queued behind the held handler: %s", jobs)
	}
	t.Logf("queued successor while predecessor handler held: %s", jobs)
	x := q.evaluate(first, old.plan, old.plan.Stop, old.fd)
	if x.Verdict != "request-accepted" {
		t.Fatalf("valid predecessor packet rejected by production request checks: %+v", x)
	}
	// This write is a separate, independently scoped delegated fixture action.
	// The production fixed actuator never gets a writable descriptor.
	q.delegatedKill(old)
	assertQueuedObservation(t, ctx, witness, "A delegated predecessor termination", true, false)
	t.Log("A: releasing handler only after original predecessor exit and recursive zero")
	q.finish(first)
	next := q.receiveHolder(holders, "successor", q.successor(), true)
	if next.plan.Stop.Leaf == old.plan.Stop.Leaf || next.plan.Stop.Run.Generation == old.plan.Stop.Run.Generation ||
		next.plan.Stop.Invocation == old.plan.Stop.Invocation {
		t.Fatal("successor did not have independent generation, invocation and workload inode")
	}
	enrollQueuedWitness(t, witness, "successor", next, next.plan.Leaf)
	assertQueuedObservation(t, ctx, witness, "A successor started after handler", true, false)

	reject := func(label string, packet stopClaim, fd *os.File) {
		t.Log(label)
		x := q.activate(control, address)
		result := q.evaluate(x, next.plan, packet, fd)
		if result.Verdict != "packet-rejected" {
			t.Fatalf("stale packet escaped canonical production validation: %+v", result)
		}
		q.finish(x)
		assertQueuedObservation(t, ctx, witness, label, true, false)
	}
	reject("B: old packet after successor started", old.plan.Stop, old.fd)
	samePins := next.plan.Stop
	samePins.Run, samePins.Invocation = old.plan.Stop.Run, old.plan.Stop.Invocation
	reject("C: successor pins and live pidfd with predecessor generation", samePins, next.fd)

	t.Log("D: concurrent predecessor clients during a delayed stale request")
	held := q.activate(control, address)
	q.concurrentClients(address, held)
	if result := q.evaluate(held, next.plan, old.plan.Stop, old.fd); result.Verdict != "packet-rejected" {
		t.Fatalf("delayed stale packet was not rejected: %+v", result)
	}
	q.finish(held)
	reject("D: replay predecessor packet after saturation", old.plan.Stop, old.fd)

	t.Log("E: successor's own valid packet")
	last := q.activate(control, address)
	if result := q.evaluate(last, next.plan, next.plan.Stop, next.fd); result.Verdict != "request-accepted" {
		t.Fatalf("valid successor packet rejected by production request checks: %+v", result)
	}
	q.delegatedKill(next)
	assertQueuedObservation(t, ctx, witness, "E delegated successor termination", true, true)
	q.finish(last)
	fixtureOK(t, fixtureJSON(witness, "finish"))
	fixtureOK(t, awaitFixtureProcess(ctx, witnessDone))
	for _, h := range []queuedHolder{next, old, by} {
		q.releaseHolder(h)
	}
	fixtureOK(t, awaitFixtureProcess(ctx, oldDone))
	fixtureOK(t, awaitFixtureProcess(ctx, byDone))
}
