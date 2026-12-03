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
	"strings"
	"syscall"
	"testing"
	"time"
)

type witnessSample struct {
	Witness                                                string
	Parent, Descendant, Bystander                          int
	ParentExited, DescendantExited, BystanderExited, Empty bool
}

func validateWitnessSample(w witnessSample, terminal bool) error {
	if w.Parent <= 1 || w.Descendant <= 1 || w.Bystander <= 1 ||
		w.Parent == w.Descendant || w.Descendant == w.Bystander || w.Parent == w.Bystander ||
		!w.ParentExited || w.BystanderExited || w.DescendantExited != terminal || w.Empty != terminal {
		return fmt.Errorf("%w: contradictory or incomplete witness sample: %+v", ErrUnverified, w)
	}
	return nil
}

func waitFixture(ctx context.Context, take func() (bool, error)) error {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if complete, err := take(); err != nil || complete {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func fixturePIDFD(pid int) (*os.File, error) {
	const pidfdOpen = 434 // Linux/AMD64
	fd, _, err := syscall.Syscall(pidfdOpen, uintptr(pid), 0, 0)
	if err != 0 {
		return nil, err
	}
	return os.NewFile(fd, "fixture-pidfd"), nil
}

func openFixtureGroup(path string) (*os.File, error) {
	mount, err := os.OpenFile("/sys/fs/cgroup", syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer mount.Close()
	return openAt(mount, strings.TrimPrefix(path, "/"), syscall.O_RDONLY|syscall.O_DIRECTORY, true)
}

func fixturePeer(t *testing.T, conn *net.UnixConn, group, role string) *os.File {
	t.Helper()
	peer, cred, err := Peer(conn)
	fixtureOK(t, err)
	defer peer.Close()
	pid, err := requireFixtureMember(peer, group)
	fixtureOK(t, err)
	if cred.Uid != uint32(os.Getuid()) || cred.Gid != uint32(os.Getgid()) || int(cred.Pid) != pid {
		t.Fatal("unexpected fixture holder credentials")
	}
	fixtureOK(t, passCredentials(conn))
	fixtureOK(t, fixtureJSON(conn, "identify"))
	var got string
	fds, err := fixtureReceived(conn, 1, &got, cred)
	fixtureOK(t, err)
	holder := fds[0]
	t.Cleanup(func() { holder.Close() })
	actual, err := requireFixtureMember(holder, group)
	fixtureOK(t, err)
	if got != role || actual != pid {
		t.Fatal("holder pidfd does not match authenticated socket peer")
	}
	raw, err := conn.SyscallConn()
	fixtureOK(t, err)
	var optErr error
	fixtureOK(t, raw.Control(func(fd uintptr) {
		optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 0)
	}))
	fixtureOK(t, optErr)
	return holder
}

func fixtureDial(t *testing.T, path string, limit time.Time) *net.UnixConn {
	t.Helper()
	ctx, cancel := context.WithDeadline(context.Background(), limit)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", path)
	fixtureOK(t, err)
	socket := conn.(*net.UnixConn)
	t.Cleanup(func() { socket.Close() })
	fixtureOK(t, socket.SetDeadline(limit))
	return socket
}

func runFixtureHolder(t *testing.T, role string, cfg fixtureConfig) {
	conn := fixtureDial(t, cfg.Control, cfg.Deadline)
	fixtureOK(t, fixtureExpect(conn, "identify"))
	self, err := fixturePIDFD(os.Getpid())
	fixtureOK(t, err)
	defer self.Close()
	group := cfg.Bystand
	if role == "anchor" {
		group = cfg.Target
	}
	_, err = requireFixtureMember(self, group)
	fixtureOK(t, err)
	fixtureOK(t, fixtureJSON(conn, role, self))
	if role == "anchor" {
		var placement fixturePlacement
		fixtureOK(t, fixtureRead(conn, &placement))
		cfg.TargetID, cfg.Leaf = placement.Scope, placement.Leaf
		parent, err := openFixtureGroup(cfg.Target)
		fixtureOK(t, err)
		defer parent.Close()
		fixtureOK(t, verifyCgroup(parent, cfg.TargetID))
		leaf, err := openAt(parent, workloadLeaf, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
		fixtureOK(t, err)
		defer leaf.Close()
		fixtureOK(t, verifyCgroup(leaf, cfg.Leaf))
		exe, err := os.Executable()
		fixtureOK(t, err)
		child := fixtureCommand(t, "parent", cfg, exe)
		child.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(leaf.Fd())}
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		fixtureOK(t, child.Run())
		fixtureOK(t, fixtureJSON(conn, "parent-exited-zero"))
	}
	fixtureOK(t, fixtureExpect(conn, "release"))
}

func runFixtureParent(t *testing.T, cfg fixtureConfig) {
	group := cfg.Target + "/" + workloadLeaf
	self, err := fixturePIDFD(os.Getpid())
	fixtureOK(t, err)
	defer self.Close()
	_, err = requireFixtureMember(self, group)
	fixtureOK(t, err)
	dir, err := openFixtureGroup(group)
	fixtureOK(t, err)
	defer dir.Close()
	fixtureOK(t, verifyCgroup(dir, cfg.Leaf))

	conn := fixtureDial(t, cfg.Witness, cfg.Deadline)
	fixtureOK(t, fixtureExpect(conn, "handoff"))
	exe, err := os.Executable()
	fixtureOK(t, err)
	child := fixtureCommand(t, "descendant", cfg, exe)
	nativeFD := -1
	child.SysProcAttr = &syscall.SysProcAttr{PidFD: &nativeFD}
	// The descendant must not retain the parent's protocol or transcript fds.
	fixtureOK(t, child.Start())
	if nativeFD < 0 {
		t.Fatal("descendant creation returned no pidfd")
	}
	descendant := os.NewFile(uintptr(nativeFD), "descendant-pidfd")
	defer descendant.Close()
	pid, err := requireFixtureMember(descendant, group)
	fixtureOK(t, err)
	if pid != child.Process.Pid {
		t.Fatal("descendant pidfd does not match the child created by the parent")
	}
	fixtureOK(t, fixtureJSON(conn, cfg.Run, self, descendant, dir))
	fixtureOK(t, fixtureExpect(conn, "release-parent"))
}

func fixtureChildOf(pid, parent int) error {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return err
	}
	at := strings.LastIndex(string(data), ") ")
	if at < 0 {
		return ErrUnverified
	}
	parts := strings.Fields(string(data[at+2:]))
	if len(parts) < 2 || parts[1] != fmt.Sprint(parent) {
		return fmt.Errorf("%w: expected live child of fixture parent", ErrUnverified)
	}
	return nil
}

func fixtureReadOnly(fd *os.File) error {
	flags, _, err := syscall.Syscall(syscall.SYS_FCNTL, fd.Fd(), syscall.F_GETFL, 0)
	if err != 0 || flags&(oPath|syscall.O_ACCMODE) != syscall.O_RDONLY {
		return fmt.Errorf("%w: expected read-only observation descriptor", ErrUnverified)
	}
	return nil
}

func witnessNoKillFD() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		target, err := os.Readlink("/proc/self/fd/" + entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if strings.HasSuffix(strings.TrimSuffix(target, " (deleted)"), "/cgroup.kill") {
			return fmt.Errorf("%w: witness inherited cgroup.kill", ErrUnverified)
		}
	}
	return nil
}

func witnessPIDFDs(parent, descendant, bystander *os.File) error {
	if !isPIDFD(parent) || !isPIDFD(descendant) || !isPIDFD(bystander) {
		return fmt.Errorf("%w: required parent, descendant or bystander pidfd missing", ErrUnverified)
	}
	return nil
}

func witnessPopulation(events *os.File) (bool, error) {
	var data [4097]byte
	n, err := events.ReadAt(data[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return population(data[:n])
}

func observeFixturePhase(ctx context.Context, terminal bool, take func() (witnessSample, error)) (witnessSample, error) {
	var last witnessSample
	err := waitFixture(ctx, func() (bool, error) {
		w, err := take()
		last = w
		if err != nil {
			return false, err
		}
		if w.BystanderExited || (!terminal && (w.Empty || w.DescendantExited)) ||
			(terminal && !w.ParentExited) {
			return false, fmt.Errorf("%w: contradictory witness evidence: %+v", ErrUnverified, w)
		}
		// Exit notification and cgroup population can change on different
		// schedules; settlement requires both observations before the deadline.
		if validateWitnessSample(w, terminal) == nil {
			return true, nil
		}
		return false, nil
	})
	return last, err
}

func runFixtureWitness(t *testing.T, cfg fixtureConfig) {
	controller := unixConn(t, os.NewFile(3, "witness-controller"))
	fixtureOK(t, controller.SetDeadline(cfg.Deadline))
	inherited := os.NewFile(4, "parent-listener")
	listener, err := net.FileListener(inherited)
	inherited.Close()
	fixtureOK(t, err)
	defer listener.Close()
	l := listener.(*net.UnixListener)
	fixtureOK(t, l.SetDeadline(cfg.Deadline))
	by := os.NewFile(5, "witness-bystander")
	defer by.Close()
	fixtureOK(t, witnessNoKillFD())
	witness, err := fixtureGroup(os.Getpid())
	fixtureOK(t, err)
	for _, scope := range []string{cfg.Target, cfg.Bystand} {
		if witness == scope || strings.HasPrefix(witness, scope+"/") {
			t.Fatal("witness is inside a fixture scope")
		}
	}
	byPID, err := requireFixtureMember(by, cfg.Bystand)
	fixtureOK(t, err)
	bystandDir, err := openFixtureGroup(cfg.Bystand)
	fixtureOK(t, err)
	defer bystandDir.Close()
	fixtureOK(t, verifyCgroup(bystandDir, cfg.BystandID))
	fixtureOK(t, fixtureJSON(controller, "witness-ready"))
	parentConn := acceptFixture(t, l, cfg.Deadline)
	peer, creds, err := Peer(parentConn)
	fixtureOK(t, err)
	defer peer.Close()
	leaf := cfg.Target + "/" + workloadLeaf
	pid, err := requireFixtureMember(peer, leaf)
	fixtureOK(t, err)
	if creds.Uid != uint32(os.Getuid()) || creds.Gid != uint32(os.Getgid()) || int(creds.Pid) != pid {
		t.Fatal("workload parent credential mismatch")
	}
	fixtureOK(t, passCredentials(parentConn))
	fixtureOK(t, fixtureJSON(parentConn, "handoff"))
	var got Run
	fds, err := fixtureReceived(parentConn, 3, &got, creds)
	fixtureOK(t, err)
	parent, descendant, receivedGroup := fds[0], fds[1], fds[2]
	for _, fd := range fds {
		defer fd.Close()
	}
	if got != cfg.Run {
		t.Fatal("workload handoff run mismatch")
	}
	fixtureOK(t, witnessPIDFDs(parent, descendant, by))
	parentPID, err := requireFixtureMember(parent, leaf)
	fixtureOK(t, err)
	descendantPID, err := requireFixtureMember(descendant, leaf)
	fixtureOK(t, err)
	if parentPID != pid || parentPID == descendantPID {
		t.Fatal("parent and descendant identity substitution")
	}
	fixtureOK(t, fixtureChildOf(descendantPID, parentPID))
	targetDir, err := openFixtureGroup(cfg.Target)
	fixtureOK(t, err)
	defer targetDir.Close()
	fixtureOK(t, verifyCgroup(targetDir, cfg.TargetID))
	independentLeaf, err := openAt(targetDir, workloadLeaf, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	fixtureOK(t, err)
	defer independentLeaf.Close()
	fixtureOK(t, verifyCgroup(independentLeaf, cfg.Leaf))
	fixtureOK(t, verifyCgroup(receivedGroup, cfg.Leaf))
	fixtureOK(t, fixtureReadOnly(receivedGroup))
	events, err := openAt(receivedGroup, "cgroup.events", syscall.O_RDONLY, true)
	fixtureOK(t, err)
	defer events.Close()
	fixtureOK(t, fixtureReadOnly(events))
	fixtureOK(t, witnessNoKillFD())
	fmt.Printf("witness cgroup=%s; original read-only cgroup and event descriptors verified; no cgroup.kill descriptor\n", witness)

	check := func() (witnessSample, error) {
		w := witnessSample{Witness: witness, Parent: parentPID, Descendant: descendantPID, Bystander: byPID}
		if err := witnessPIDFDs(parent, descendant, by); err != nil {
			return w, err
		}
		var err error
		if w.Empty, err = witnessPopulation(events); err != nil {
			return w, err
		}
		if w.ParentExited, err = pollExit(parent); err != nil {
			return w, err
		}
		if w.DescendantExited, err = pollExit(descendant); err != nil {
			return w, err
		}
		w.BystanderExited, err = pollExit(by)
		if err == nil && !w.BystanderExited {
			_, err = requireFixtureMember(by, cfg.Bystand)
		}
		return w, err
	}
	fixtureOK(t, fixtureJSON(parentConn, "release-parent"))
	ctx, cancel := context.WithDeadline(context.Background(), cfg.Deadline)
	defer cancel()
	before, err := observeFixturePhase(ctx, false, check)
	fixtureOK(t, err)
	_, err = requireFixtureMember(descendant, leaf)
	fixtureOK(t, err)
	fixtureOK(t, fixtureJSON(controller, before, descendant))
	fixtureOK(t, fixtureExpect(controller, "observe-terminal"))
	after, err := observeFixturePhase(ctx, true, check)
	fixtureOK(t, err)
	fixtureOK(t, witnessNoKillFD())
	fixtureOK(t, fixtureJSON(controller, after))
}

func TestDescendantFixtureProcess(t *testing.T) {
	role := os.Getenv(descendantHelper)
	if role == "" || os.Getenv(descendantOptIn) != "1" {
		t.Skip("delegated fixture subprocess entry")
	}
	var cfg fixtureConfig
	fixtureOK(t, json.Unmarshal([]byte(os.Getenv(descendantConfig)), &cfg))
	if !cfg.Run.valid() || os.Geteuid() == 0 || !time.Now().Before(cfg.Deadline) {
		t.Fatal("invalid fixture subprocess environment")
	}
	uid := os.Getuid()
	stem := fmt.Sprintf("/user.slice/user-%d.slice/user@%d.service/app.slice/gosung-test-descendant-%s", uid, uid, cfg.Run.ID)
	if cfg.Target != stem+"-target.scope" || cfg.Bystand != stem+"-bystander.scope" {
		t.Fatal("fixture subprocess requested an unexpected scope")
	}
	switch role {
	case "anchor", "bystander":
		runFixtureHolder(t, role, cfg)
	case "parent":
		runFixtureParent(t, cfg)
	case "witness":
		runFixtureWitness(t, cfg)
	case "descendant":
		reader, writer := pipe(t)
		defer writer.Close()
		// Both ends are private. Parent exit cannot release this process.
		_, _ = io.Copy(io.Discard, reader)
	default:
		t.Fatal("unknown delegated fixture role")
	}
}

func TestDescendantFixtureRejectsReplacedScope(t *testing.T) {
	original := fixtureStamp{"/delegation/fixture.scope", "original-invocation", Identity{11, 13}}
	leaf := Identity{11, 15}
	for _, change := range []struct {
		name  string
		stamp fixtureStamp
		leaf  Identity
	}{
		{"device", fixtureStamp{original.Path, original.Invocation, Identity{12, 13}}, leaf},
		{"scope-inode", fixtureStamp{original.Path, original.Invocation, Identity{11, 14}}, leaf},
		{"leaf-inode", original, Identity{11, 16}},
		{"successor", fixtureStamp{original.Path, "successor-invocation", original.ID}, leaf},
		{"outside-path", fixtureStamp{"/another.scope", original.Invocation, original.ID}, leaf},
	} {
		t.Run(change.name, func(t *testing.T) {
			for _, op := range []string{"kill", "cleanup"} {
				err := fixtureAction(original, leaf, func() (fixtureStamp, Identity, error) {
					return change.stamp, change.leaf, nil
				}, func() error {
					t.Errorf("%s attempted after scope identity changed", op)
					return nil
				})
				if !errors.Is(err, ErrUnverified) {
					t.Fatalf("%s didn't reject changed scope: %v", op, err)
				}
			}
		})
	}
	fixtureOK(t, fixtureAction(original, leaf, func() (fixtureStamp, Identity, error) {
		return original, leaf, nil
	}, func() error { return nil }))
}

func TestDescendantFixtureRejectsMissingPIDFD(t *testing.T) {
	self, err := fixturePIDFD(os.Getpid())
	fixtureOK(t, err)
	defer self.Close()
	for i := range 3 {
		fds := [3]*os.File{self, self, self}
		fds[i] = nil
		if !errors.Is(witnessPIDFDs(fds[0], fds[1], fds[2]), ErrUnverified) {
			t.Fatalf("accepted absent pidfd at slot %d", i)
		}
	}
}

func TestDescendantFixtureSettlement(t *testing.T) {
	before := witnessSample{Witness: "/outside", Parent: 2, Descendant: 3, Bystander: 4, ParentExited: true}
	terminal := before
	terminal.Empty, terminal.DescendantExited = true, true
	for _, check := range []struct {
		name     string
		w        witnessSample
		terminal bool
		want     error
	}{
		{"orphan-survives", before, false, nil},
		{"terminal", terminal, true, nil},
		{"timeout-descendant-still-live", before, true, context.DeadlineExceeded},
		{"timeout-cgroup-still-populated", witnessSample{Parent: 2, Descendant: 3, Bystander: 4, ParentExited: true, DescendantExited: true}, true, context.DeadlineExceeded},
		{"contradictory-before-kill", terminal, false, ErrUnverified},
		{"bystander-exit", witnessSample{Parent: 2, Descendant: 3, Bystander: 4, ParentExited: true, DescendantExited: true, Empty: true, BystanderExited: true}, true, ErrUnverified},
	} {
		t.Run(check.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			_, err := observeFixturePhase(ctx, check.terminal, func() (witnessSample, error) { return check.w, nil })
			if !errors.Is(err, check.want) {
				t.Fatalf("settlement returned %v, want %v", err, check.want)
			}
		})
	}
}
