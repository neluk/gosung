//go:build linux && amd64 && cgo

package inert

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

func testRun(t *testing.T) Run {
	t.Helper()
	boot, err := (clock.Native{}).BootID()
	if err != nil {
		t.Fatal(err)
	}
	return Run{boot, lease.NewToken(), lease.NewToken(), lease.NewToken()}
}

func TestRuntimeStatus(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	const zero = "0000000000000000"
	status := fmt.Sprintf("Uid:\t%s\nGid:\t%s\nGroups:\nNoNewPrivs:\t1\nSeccomp:\t2\n", ids(uid), ids(gid))
	for _, name := range []string{"CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"} {
		status += name + ":\t" + zero + "\n"
	}
	if _, err := verifyStatus(status, uid, gid); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct{ before, after string }{
		{"Seccomp:\t2", "Seccomp: 0"}, {"Groups:\n", "Groups: 65534\n"}, {"CapBnd:\t" + zero, "CapBnd: 0000000000000140"},
		{"NoNewPrivs:\t1", "NoNewPrivs: 0"}, {"CapAmb:\t" + zero, "CapAmb: 0000000000000040"},
		{"Uid:\t" + ids(uid), "Uid: 1000 1000 0 1000"}, {"CapInh:", "missing:"},
	} {
		if _, err := verifyStatus(strings.Replace(status, change.before, change.after, 1), uid, gid); err == nil {
			t.Fatalf("accepted %s", change.after)
		}
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		for _, prefix := range []string{"Uid:", "Gid:", "Groups:", "Cap", "NoNewPrivs:"} {
			if strings.HasPrefix(line, prefix) {
				t.Log(line)
				break
			}
		}
	}
	t.Log("status parser tested with synthetic exact credentials; positive native credential transition is separate")
}

type child struct {
	cmd   *exec.Cmd
	pidfd *os.File
	done  bool
}

func spawn(t *testing.T, role string, cfg any, files ...*os.File) (*child, *bufio.Reader) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestRoleProcess$")
	cmd.Env = []string{"GOSUNG_INERT_TEST_ROLE=" + role, "GOSUNG_INERT_TEST_CONFIG=" + string(data), "GORACE=atexit_sleep_ms=0"}
	cmd.ExtraFiles = files
	cmd.Stderr = os.Stderr
	pidfd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &pidfd}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &child{cmd: cmd}
	t.Cleanup(func() {
		if !c.done {
			_ = cmd.Process.Kill()
			_ = c.wait()
		}
		if c.pidfd != nil {
			c.pidfd.Close()
		}
	})
	if pidfd < 0 {
		t.Fatal("kernel did not provide child pidfd")
	}
	c.pidfd = os.NewFile(uintptr(pidfd), "spawn-pidfd")
	return c, bufio.NewReader(output)
}

func (c *child) wait() error {
	c.done = true
	return c.cmd.Wait()
}

type watchConfig struct {
	Run    Run
	Limits WatchLimits
}

func TestRoleProcess(t *testing.T) {
	role := os.Getenv("GOSUNG_INERT_TEST_ROLE")
	if role == "" {
		t.Skip("subprocess entry")
	}
	decode := func(out any) {
		if err := json.Unmarshal([]byte(os.Getenv("GOSUNG_INERT_TEST_CONFIG")), out); err != nil {
			t.Fatal(err)
		}
	}
	switch role {
	case "holder", "nondumpable":
		if role == "nondumpable" {
			if _, _, err := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); err != 0 {
				t.Fatal(err)
			}
		}
		control := os.NewFile(3, "inert-lifetime")
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, control)
		control.Close()
	case "watchdog":
		var cfg watchConfig
		decode(&cfg)
		input := os.NewFile(3, "supervisor-liveness")
		containment := os.NewFile(4, "test-only-workload-lifetime")
		state := os.NewFile(5, "watchdog-state")
		fmt.Println("ready")
		reason := WatchOnce(context.Background(), state, cfg.Run, cfg.Limits, input)
		containment.Close()
		fmt.Println(reason)
		state.Close()
	case "profile-supervisor":
		var e ExpectedTransfer
		decode(&e)
		socket := unixConn(t, os.NewFile(3, "profile-channel"))
		defer socket.Close()
		f, err := NewReceiver(e).Receive(socket)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		control := os.NewFile(4, "inert-lifetime")
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, control)
		control.Close()
	default:
		t.Fatal("unknown test role")
	}
}

func line(t *testing.T, output *bufio.Reader) string {
	t.Helper()
	result := make(chan string, 1)
	go func() {
		value, _ := output.ReadString('\n')
		result <- strings.TrimSpace(value)
	}()
	select {
	case value := <-result:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("inert subprocess did not report status")
		return ""
	}
}

func ready(t *testing.T, output *bufio.Reader) {
	t.Helper()
	if value := line(t, output); value != "ready" {
		t.Fatalf("inert subprocess startup: %q", value)
	}
}

func pipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { read.Close(); write.Close() })
	return read, write
}

func socketFiles(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := os.NewFile(uintptr(fds[0]), "seqpacket-a"), os.NewFile(uintptr(fds[1]), "seqpacket-b")
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func unixConn(t *testing.T, f *os.File) *net.UnixConn {
	t.Helper()
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		t.Fatal("expected Unix connection")
	}
	_ = u.SetDeadline(time.Now().Add(4 * time.Second))
	t.Cleanup(func() { u.Close() })
	return u
}

func observe(t *testing.T, f *os.File) Process {
	t.Helper()
	p, err := ObserveProcess(f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func file(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func pin(t *testing.T, f *os.File) Identity {
	t.Helper()
	id, err := fileIdentity(f)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func expected(t *testing.T, peer *net.UnixConn, run Run, kind DescriptorKind) ExpectedTransfer {
	t.Helper()
	f, creds, err := Peer(peer)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if creds.Pid != int32(os.Getpid()) {
		t.Fatal("socketpair peer must be its creator")
	}
	return ExpectedTransfer{Message: Transfer{1, run, lease.NewToken(), kind},
		PeerUID: creds.Uid, PeerGID: creds.Gid, Peer: observe(t, f)}
}

func TestDescriptorHandoff(t *testing.T) {
	run := testRun(t)
	control, writer := pipe(t)
	proc, log := spawn(t, "holder", nil, control)
	control.Close()
	ready(t, log)
	otherInput, _ := pipe(t)
	other, otherLog := spawn(t, "holder", nil, otherInput)
	otherInput.Close()
	ready(t, otherLog)
	parent := t.TempDir()
	if err := os.Mkdir(filepath.Join(parent, "worker"), 0700); err != nil {
		t.Fatal(err)
	}
	dir := file(t, filepath.Join(parent, "worker"))
	rd, wr := pipe(t)
	cases := []struct {
		name        string
		kind        DescriptorKind
		good, wrong *os.File
	}{
		{"pidfd", ProcessHandle, proc.pidfd, other.pidfd},
		{"profile", ProfileHandle, dir, rd},
		{"publisher", PublisherHandle, wr, rd},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, bad := range []string{"", "kind-or-identity", "peer", "stale-run", "duplicate-rights", "truncated-rights"} {
				t.Run("delivery"+bad, func(t *testing.T) {
					a, b := socketFiles(t)
					send, recv := unixConn(t, a), unixConn(t, b)
					e := expected(t, recv, run, tc.kind)
					e.ProfileUID, e.ProfileGID = uint32(os.Geteuid()), uint32(os.Getegid())
					e.Object = pin(t, tc.good)
					e.Process = observe(t, proc.pidfd)
					message, transmitted := e.Message, tc.good
					switch bad {
					case "kind-or-identity":
						transmitted = tc.wrong
					case "peer":
						e.PeerUID++
					case "stale-run":
						message.Run.Generation = lease.NewToken()
					}
					if bad == "duplicate-rights" || bad == "truncated-rights" {
						body, _ := json.Marshal(message)
						n := 2
						if bad == "truncated-rights" {
							n = 16
						}
						fds := make([]int, n)
						for i := range fds {
							fds[i] = int(transmitted.Fd())
						}
						if _, _, err := send.WriteMsgUnix(body, syscall.UnixRights(fds...), nil); err != nil {
							t.Fatal(err)
						}
					} else if err := sendDescriptor(send, message, transmitted); err != nil {
						t.Fatal(err)
					}
					r := NewReceiver(e)
					before := fdCount(t)
					got, err := r.Receive(recv)
					if bad == "" {
						if err != nil || pin(t, got) != e.Object {
							t.Fatalf("accept: %v", err)
						}
						got.Close()
					} else if got != nil || err == nil {
						t.Fatal("accepted invalid descriptor or identity")
					}
					if after := fdCount(t); after != before-1 {
						t.Fatalf("descriptor leak: before %d after %d", before, after)
					}
					if duplicate, err := r.Receive(recv); duplicate != nil || err == nil {
						t.Fatal("accepted replay")
					}
				})
			}
		})
	}
	a, b := socketFiles(t)
	send, recv := unixConn(t, a), unixConn(t, b)
	e := expected(t, recv, run, ProcessHandle)
	e.Process = observe(t, proc.pidfd)
	if err := Send(send, e.Message, proc.pidfd); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if err := proc.wait(); err != nil {
		t.Fatal(err)
	}
	if got, err := NewReceiver(e).Receive(recv); got != nil || err == nil {
		t.Fatal("accepted queued handle after child exited")
	}
}

func fdCount(t *testing.T) int {
	t.Helper()
	items, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}

func TestCgroupBoundary(t *testing.T) {
	for _, entry := range []struct {
		contents     string
		empty, valid bool
	}{
		{"populated 0\nfrozen 0\n", true, true}, {"populated 1\n", false, true},
		{"populated 0\npopulated 1\n", false, false}, {"populated 2\n", false, false},
		{"frozen 0\n", false, false}, {"populated 0", false, false},
	} {
		empty, err := population([]byte(entry.contents))
		if empty != entry.empty || (err == nil) != entry.valid {
			t.Fatalf("%q empty=%t err=%v", entry.contents, empty, err)
		}
	}
	dir := file(t, t.TempDir())
	if _, err := OpenRunCgroup(dir, pin(t, dir), Identity{1, 1}, testRun(t), false); err == nil {
		t.Fatal("accepted a regular filesystem as a cgroup")
	}
	cgroupMount := file(t, "/sys/fs/cgroup")
	if err := verifyCgroup(cgroupMount, pin(t, cgroupMount)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	path, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "0::/")
	if !ok || path == "" {
		t.Skip("no observable non-root cgroup for read-only scope test")
	}
	member, err := openAt(cgroupMount, path, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		t.Fatal(err)
	}
	defer member.Close()
	real := &Cgroup{dir: member, pin: pin(t, member), run: testRun(t)}
	if empty, err := real.Empty(); err != nil || empty {
		t.Fatalf("live process not reflected in real cgroup.events: empty=%t err=%v", empty, err)
	}
	t.Log("observed recursive populated=1 in the real cgroup; no kernel mutation")

}

func TestNativeCgroupKill(t *testing.T) {
	t.Skip("no verified writable dedicated cgroup delegation in this task; no cgroup mutation or native PID 1 trial")
}

func TestInventoryRecovery(t *testing.T) {
	home := file(t, t.TempDir())
	run := testRun(t)
	initial := Inventory{run, lease.Scope{Member: "fixture", Resource: "inert", Day: "2026-12-02"},
		time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), time.Minute, true}
	if _, err := Recover(home, run); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("unprovisioned recovery: %v", err)
	}
	if err := Provision(home, initial); err != nil {
		t.Fatal(err)
	}
	if err := Provision(home, initial); !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("duplicate provision: %v", err)
	}
	for range 3 {
		got, err := Recover(home, run)
		if err != nil || !reflect.DeepEqual(initial, got) {
			t.Fatalf("recovery changed inventory: %#v %v", got, err)
		}
	}
	changed := run
	changed.Generation = lease.NewToken()
	if _, err := Recover(home, changed); err == nil {
		t.Fatal("recovered an unrelated generation")
	}
}

func TestPublisherTransferConsumesWriter(t *testing.T) {
	a, b := socketFiles(t)
	send, recv := unixConn(t, a), unixConn(t, b)
	run := testRun(t)
	e := expected(t, recv, run, PublisherHandle)
	read, write := pipe(t)
	e.Object = pin(t, write)
	if err := TransferPublisher(send, e.Message, write); err != nil {
		t.Fatal(err)
	}
	if _, err := write.WriteString("unapproved duplicate"); err == nil {
		t.Fatal("sender kept writer")
	}
	received, err := NewReceiver(e).Receive(recv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := received.WriteString("x"); err != nil {
		t.Fatal(err)
	}
	received.Close()
	content, err := io.ReadAll(read)
	if err != nil || string(content) != "x" {
		t.Fatalf("publisher EOF: %q, %v", content, err)
	}
}

func TestPublisherWitnessRequiresWriterClosure(t *testing.T) {
	control, stop := pipe(t)
	child, log := spawn(t, "holder", nil, control)
	control.Close()
	ready(t, log)
	reader, writer := pipe(t)
	p, err := ObservePublisher(testRun(t), child.pidfd, observe(t, child.pidfd), reader, pin(t, reader))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	stop.Close()
	if err := child.wait(); err != nil {
		t.Fatal(err)
	}
	if p.closed() {
		t.Fatal("publisher exit hid an open writer")
	}
	writer.Close()
	if !p.closed() {
		t.Fatal("terminal publisher not observed")
	}
}

// Even a same-UID parent holding the original pidfd cannot obtain C.2's
// executable identity once the gate applies the required dumpability policy.
func TestNondumpableGateProvenance(t *testing.T) {
	reader, writer := pipe(t)
	defer writer.Close()
	gate, log := spawn(t, "nondumpable", nil, reader)
	reader.Close()
	ready(t, log)
	if _, err := livePID(gate.pidfd); err != nil {
		t.Fatal(err)
	}
	if _, err := ObserveProcess(gate.pidfd); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("expected protected proc exe access denial, got %v", err)
	}
}

func TestManagerLeafRequiresPID1Actuator(t *testing.T) {
	run := testRun(t)
	scope := Cgroup{run: run, managerOwned: true}
	if err := scope.Terminate(context.Background(), run); !errors.Is(err, ErrUnverified) {
		t.Fatal("manager-owned leaf admitted direct termination")
	}
	if _, err := OpenManagerCgroup(Identity{Inode: 1}, Identity{Inode: 1}, run, false); !errors.Is(err, ErrUnverified) {
		t.Fatal("slice accepted as a role leaf")
	}
}

func TestEscrowRequiresLockedDescription(t *testing.T) {
	dir := t.TempDir()
	f := file(t, dir)
	if err := VerifyProfileLock(f); !errors.Is(err, ErrUnverified) {
		t.Fatal("unlocked OFD accepted")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	copy, err := dup(f)
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	if err := VerifyProfileLock(copy); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProfileLock(file(t, dir)); !errors.Is(err, ErrUnverified) {
		t.Fatal("new open mistaken for escrow")
	}
}
