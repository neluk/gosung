//go:build linux && amd64 && cgo

package inert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

const descendantOptIn = "GOSUNG_RUN_DESCENDANT_CGROUP_FIXTURE"
const descendantHelper = "GOSUNG_DESCENDANT_FIXTURE_HELPER"
const descendantConfig = "GOSUNG_DESCENDANT_FIXTURE_CONFIG"
const workloadLeaf = "workload"

type fixtureStamp struct {
	Path, Invocation string
	ID               Identity
}

type fixtureScope struct {
	root    *os.File
	dir     *os.File
	unit    string
	stamp   fixtureStamp
	manager fixtureManager
}

type fixtureManager struct {
	env  []string
	base string
}

func (m fixtureManager) properties(ctx context.Context, user bool, unit, names string) (map[string]string, error) {
	mode := "--system"
	if user {
		mode = "--user"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", mode, "--no-pager", "show",
		"--property="+names, "--", unit)
	cmd.Env = m.env
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("systemctl %s %s: %w: %s", mode, unit, err, bytes.TrimSpace(exit.Stderr))
		}
		return nil, fmt.Errorf("systemctl %s %s: %w", mode, unit, err)
	}
	props := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, dup := props[key]; !ok || dup {
			return nil, ErrUnverified
		}
		props[key] = value
	}
	return props, nil
}

func fixtureGroup(pid int) (string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	path, ok := strings.CutPrefix(strings.TrimSuffix(string(data), "\n"), "0::")
	if !ok || !strings.HasPrefix(path, "/") || filepath.Clean(path) != path || strings.Contains(path, "\n") {
		return "", ErrUnverified
	}
	return path, nil
}

func requireFixtureMember(handle *os.File, group string) (int, error) {
	pid, err := livePID(handle)
	if err != nil {
		return 0, err
	}
	actual, err := fixtureGroup(pid)
	again, liveErr := livePID(handle)
	if err != nil || liveErr != nil || actual != group || again != pid {
		return 0, fmt.Errorf("%w: pidfd membership want %q, observed %q", ErrUnverified, group, actual)
	}
	return pid, nil
}

func (m fixtureManager) observe(ctx context.Context, root *os.File, unit string) (fixtureStamp, *os.File, error) {
	props, err := m.properties(ctx, true, unit, "Id,LoadState,ActiveState,ControlGroup,InvocationID,Delegate,Transient")
	if err != nil {
		return fixtureStamp{}, nil, err
	}
	want := m.base + "/app.slice/" + unit
	inv := props["InvocationID"]
	if props["Id"] != unit || props["LoadState"] != "loaded" || props["ActiveState"] != "active" ||
		props["Transient"] != "yes" || props["Delegate"] != "yes" || props["ControlGroup"] != want ||
		!lease.ValidToken(inv) || inv == strings.Repeat("0", 32) {
		return fixtureStamp{}, nil, fmt.Errorf("%w: scope %s: %v", ErrUnverified, unit, props)
	}
	dir, err := openAt(root, unit, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		return fixtureStamp{}, nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(dir.Fd()), &st); err != nil || st.Uid != uint32(os.Geteuid()) ||
		verifyCgroup(dir, identity(st)) != nil {
		dir.Close()
		return fixtureStamp{}, nil, fmt.Errorf("%w: scope directory ownership or filesystem", ErrUnverified)
	}
	return fixtureStamp{want, inv, identity(st)}, dir, nil
}

func fixturePreflight(t *testing.T, ctx context.Context) (fixtureManager, *os.File) {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 || uid != os.Geteuid() {
		t.Fatal("delegated fixture requires an ordinary non-root UID")
	}
	base := fmt.Sprintf("/user.slice/user-%d.slice/user@%d.service", uid, uid)
	runtime := fmt.Sprintf("/run/user/%d", uid)
	manager := fixtureManager{
		env:  []string{"PATH=/usr/bin:/bin", "LANG=C", "SYSTEMD_COLORS=0", "XDG_RUNTIME_DIR=" + runtime, "DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtime + "/bus"},
		base: base,
	}
	mount, err := os.OpenFile("/sys/fs/cgroup", syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	fixtureOK(t, err)
	t.Cleanup(func() { mount.Close() })
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(mount.Fd()), &fs); err != nil || fs.Type != cgroupV2 {
		t.Fatalf("opt-in prerequisite: unified cgroup v2: %v", err)
	}
	props, err := manager.properties(ctx, false, fmt.Sprintf("user@%d.service", uid), "Delegate,ControlGroup,ActiveState")
	if err != nil || props["Delegate"] != "yes" || props["ControlGroup"] != base || props["ActiveState"] != "active" {
		t.Fatalf("opt-in prerequisite: active delegated user manager at %s: %v %v (cgroup read-only=%t)", base, props, err, fs.Flags&1 != 0)
	}
	if fs.Flags&1 != 0 {
		t.Fatal("opt-in prerequisite: the runner's cgroup v2 mount is read-only")
	}
	root, err := openAt(mount, strings.TrimPrefix(base, "/")+"/app.slice", syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		t.Fatalf("opt-in prerequisite: open delegated app.slice: %v", err)
	}
	t.Cleanup(func() { root.Close() })
	delegated, err := openAt(mount, strings.TrimPrefix(base, "/")+"/cgroup.controllers", syscall.O_RDONLY, true)
	if err != nil {
		t.Fatalf("opt-in prerequisite: read delegated controllers: %v", err)
	}
	defer delegated.Close()
	controllers, err := os.ReadFile(fmt.Sprintf("/proc/self/fd/%d", delegated.Fd()))
	if err != nil || len(strings.Fields(string(controllers))) == 0 {
		t.Fatalf("opt-in prerequisite: delegated controllers: %q %v", controllers, err)
	}
	t.Logf("user delegation: %s Delegate=yes controllers=%s; cgroup2 writable mount", base, strings.TrimSpace(string(controllers)))
	return manager, root
}

func (s fixtureScope) current(ctx context.Context) (fixtureStamp, error) {
	stamp, dir, err := s.manager.observe(ctx, s.root, s.unit)
	if dir != nil {
		dir.Close()
	}
	return stamp, err
}

// Both the write and the test-only rmdir use this gate. The closure operates
// on retained descriptors, so any removed object stays detached from reuse.
func fixtureAction(want fixtureStamp, leafPin Identity, observe func() (fixtureStamp, Identity, error), action func() error) error {
	actual, leaf, err := observe()
	if err != nil {
		return err
	}
	if want.ID.Inode == 0 || leafPin.Inode == 0 || want.ID == leafPin || actual != want || leaf != leafPin {
		return fmt.Errorf("%w: original scope invocation or workload inode changed", ErrUnverified)
	}
	return action()
}

func (s fixtureScope) observeLeaf(ctx context.Context, leaf *Cgroup) (fixtureStamp, Identity, error) {
	stamp, err := s.current(ctx)
	if err != nil {
		return stamp, Identity{}, err
	}
	if err := verifyCgroup(s.dir, s.stamp.ID); err != nil {
		return stamp, Identity{}, err
	}
	if err := verifyCgroup(leaf.dir, leaf.pin); err != nil {
		return stamp, Identity{}, err
	}
	current, err := openAt(s.dir, workloadLeaf, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		return stamp, Identity{}, err
	}
	defer current.Close()
	id, err := fileIdentity(current)
	return stamp, id, err
}

func (s fixtureScope) kill(ctx context.Context, leaf *Cgroup, descendant *os.File) error {
	observe := func() (fixtureStamp, Identity, error) { return s.observeLeaf(ctx, leaf) }
	return fixtureAction(s.stamp, leaf.pin, observe, func() error {
		// The private leaf has exactly the original descendant and no subgroups.
		pid, err := requireFixtureMember(descendant, s.stamp.Path+"/"+workloadLeaf)
		if err != nil {
			return err
		}
		procs, err := leaf.control("cgroup.procs", syscall.O_RDONLY)
		if err != nil {
			return err
		}
		var buf [256]byte
		n, readErr := procs.Read(buf[:])
		procs.Close()
		if readErr != nil || string(buf[:n]) != strconv.Itoa(pid)+"\n" {
			return fmt.Errorf("%w: workload membership: %q %v", ErrUnverified, buf[:n], readErr)
		}
		list, err := openAt(s.dir, workloadLeaf, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
		if err != nil {
			return err
		}
		defer list.Close()
		if err := verifyCgroup(list, leaf.pin); err != nil {
			return err
		}
		entries, err := list.ReadDir(-1)
		if err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.IsDir() }) {
			return fmt.Errorf("%w: unexpected subgroup: %v", ErrUnverified, err)
		}
		control, err := leaf.control("cgroup.kill", oPath)
		if err != nil {
			return fmt.Errorf("pin original cgroup.kill: %w", err)
		}
		defer control.Close()
		if err := expectControlFlags(control, oPath); err != nil {
			return err
		}
		if n, err := control.WriteString("1"); n != 0 || !errors.Is(err, syscall.EBADF) {
			return fmt.Errorf("metadata descriptor write: n=%d err=%v, want EBADF", n, err)
		}
		id, err := fileIdentity(control)
		if err != nil {
			return err
		}
		writer, err := leaf.control("cgroup.kill", syscall.O_WRONLY)
		if err != nil {
			return err
		}
		defer writer.Close()
		if err := expectControlFlags(writer, syscall.O_WRONLY|syscall.O_NONBLOCK); err != nil {
			return err
		}
		var st syscall.Stat_t
		if verifyCgroup(writer, id) != nil || syscall.Fstat(int(writer.Fd()), &st) != nil ||
			st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0200 {
			return fmt.Errorf("%w: unexpected cgroup.kill control", ErrUnverified)
		}
		// The unprivileged fixture writer must remain ineligible for the
		// fixed actuator, which requires PID 1's root-owned control.
		if err := checkKillOutput(writer, control, id); !errors.Is(err, ErrUnverified) {
			return fmt.Errorf("fixed actuator accepted unprivileged fixture writer: %v", err)
		}
		return fixtureAction(s.stamp, leaf.pin, observe, func() error {
			if _, err := requireFixtureMember(descendant, s.stamp.Path+"/"+workloadLeaf); err != nil {
				return err
			}
			if n, err := writer.WriteString("1"); err != nil || n != 1 {
				return fmt.Errorf("target cgroup.kill write (n=%d): %v", n, err)
			}
			return nil
		})
	})
}

func fixtureJSON(conn *net.UnixConn, value any, fds ...*os.File) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var rights []byte
	if len(fds) != 0 {
		raw := make([]int, 0, len(fds))
		for _, fd := range fds {
			raw = append(raw, int(fd.Fd()))
		}
		rights = syscall.UnixRights(raw...)
	}
	n, oob, err := conn.WriteMsgUnix(data, rights, nil)
	if err != nil || n != len(data) || oob != len(rights) {
		return fmt.Errorf("fixture packet write: n=%d rights=%d err=%v", n, oob, err)
	}
	return nil
}

func fixtureRead(conn *net.UnixConn, value any) error {
	var data [2048]byte
	n, _, flags, _, err := conn.ReadMsgUnix(data[:], nil)
	if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || n == 0 {
		return fmt.Errorf("fixture packet read (n=%d flags=%#x): %v", n, flags, err)
	}
	return json.Unmarshal(data[:n], value)
}

func fixtureExpect(conn *net.UnixConn, want string) error {
	var got string
	if err := fixtureRead(conn, &got); err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: fixture packet %q, expected %q", ErrUnverified, got, want)
	}
	return nil
}

type fixturePlacement struct {
	Scope, Leaf Identity
}

type fixtureConfig struct {
	Run                               Run
	Control, Witness, Target, Bystand string
	TargetID, BystandID, Leaf         Identity
	Deadline                          time.Time
}

func fixtureCommand(t *testing.T, role string, cfg fixtureConfig, exe string, command ...string) *exec.Cmd {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	timeout := "-test.timeout=40s"
	if role == "descendant" {
		// A failed observation may preserve this exact process for review.
		timeout = "-test.timeout=0"
	}
	args := []string{exe, "-test.run=^TestDescendantFixtureProcess$", timeout}
	path := exe
	if len(command) != 0 {
		path = command[0]
		args = append(append(slices.Clone(command[1:]), "--"), args...)
	} else {
		args = args[1:]
	}
	cmd := exec.Command(path, args...)
	cmd.Env = []string{descendantOptIn + "=1", descendantHelper + "=" + role, descendantConfig + "=" + string(data), "GORACE=atexit_sleep_ms=0"}
	return cmd
}

func startFixture(t *testing.T, dir string, cmd *exec.Cmd, role string) <-chan error {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, role+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = f, f
	err = cmd.Start()
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done
}

func fixtureListener(t *testing.T, name string, limit time.Time) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: name, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetDeadline(limit); err != nil {
		l.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func acceptFixture(t *testing.T, l *net.UnixListener, limit time.Time) *net.UnixConn {
	t.Helper()
	conn, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(limit); err != nil {
		t.Fatal(err)
	}
	return conn
}

func fixtureReceived(conn *net.UnixConn, count int, value any, creds *syscall.Ucred) ([]*os.File, error) {
	data, files, err := receiveFilesFrom(conn, count, creds)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, value); err != nil {
		for _, file := range files {
			file.Close()
		}
		return nil, err
	}
	return files, nil
}

func fixtureOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openFixtureScope(t *testing.T, ctx context.Context, m fixtureManager, root *os.File, unit string) fixtureScope {
	t.Helper()
	stamp, fd, err := m.observe(ctx, root, unit)
	fixtureOK(t, err)
	t.Cleanup(func() { fd.Close() })
	t.Logf("pinned %s invocation=%s ControlGroup=%s device=%d inode=%d", unit, stamp.Invocation,
		stamp.Path, stamp.ID.Device, stamp.ID.Inode)
	return fixtureScope{root, fd, unit, stamp, m}
}

func fixtureGone(ctx context.Context, s fixtureScope) error {
	return waitFixture(ctx, func() (bool, error) {
		fd, err := openAt(s.root, s.unit, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
		if err == nil {
			defer fd.Close()
			id, err := fileIdentity(fd)
			if err != nil || id != s.stamp.ID {
				return false, fmt.Errorf("%w: different cgroup at retired scope name", ErrUnverified)
			}
			return false, nil
		}
		return errors.Is(err, syscall.ENOENT), nilIfMissing(err)
	})
}

func nilIfMissing(err error) error {
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return err
}

func awaitFixtureProcess(ctx context.Context, done <-chan error) error {
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestDescendantCgroupFixture(t *testing.T) {
	if os.Getenv(descendantOptIn) != "1" {
		t.Skip("set " + descendantOptIn + "=1 for the unprivileged delegated-kernel fixture")
	}
	limit := time.Now().Add(25 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), limit)
	defer cancel()
	m, root := fixturePreflight(t, ctx)
	dir, err := os.MkdirTemp("/workspaces/neluk/.staging/g2/tmp", "gdf-")
	fixtureOK(t, err)
	t.Logf("fixture transcripts retained in %s", dir)
	run := testRun(t)
	stem := "gosung-test-descendant-" + run.ID
	byUnit, targetUnit := stem+"-bystander.scope", stem+"-target.scope"
	cfg := fixtureConfig{Run: run, Control: filepath.Join(dir, "control"), Witness: filepath.Join(dir, "witness"),
		Target: m.base + "/app.slice/" + targetUnit, Bystand: m.base + "/app.slice/" + byUnit, Deadline: limit}
	control := fixtureListener(t, cfg.Control, limit)
	listener := fixtureListener(t, cfg.Witness, limit)
	exe, err := os.Executable()
	fixtureOK(t, err)
	startScope := func(role, unit string) <-chan error {
		cmd := fixtureCommand(t, role, cfg, exe, "/usr/bin/systemd-run", "--user", "--scope",
			"--slice=app.slice", "--property=Delegate=yes", "--property=CollectMode=inactive-or-failed", "--unit="+unit)
		cmd.Env = append(cmd.Env, m.env...)
		t.Logf("starting disposable scope %s", unit)
		return startFixture(t, dir, cmd, role)
	}
	t.Cleanup(func() {
		if t.Failed() {
			auditCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			for _, unit := range []string{targetUnit, byUnit} {
				values, err := m.properties(auditCtx, true, unit, "ControlGroup,InvocationID,LoadState,ActiveState")
				t.Logf("failure disposition for %s: %v err=%v; no name-based stop or cleanup write", unit, values, err)
			}
		}
	})
	byDone := startScope("bystander", byUnit)
	byConn := acceptFixture(t, control, limit)
	byScope := openFixtureScope(t, ctx, m, root, byUnit)
	by := fixturePeer(t, byConn, byScope.stamp.Path, "bystander")
	anchorDone := startScope("anchor", targetUnit)
	anchorConn := acceptFixture(t, control, limit)
	target := openFixtureScope(t, ctx, m, root, targetUnit)
	anchor := fixturePeer(t, anchorConn, target.stamp.Path, "anchor")
	if target.stamp.ID == byScope.stamp.ID || target.stamp.Invocation == byScope.stamp.Invocation {
		t.Fatal("target and bystander do not have distinct scope identities")
	}

	// The anchor keeps its scope populated while independently verified emptiness
	// is observed in the dedicated workload leaf.
	current, err := target.current(ctx)
	fixtureOK(t, err)
	if current != target.stamp {
		t.Fatal("target scope changed before workload leaf creation")
	}
	fixtureOK(t, syscall.Mkdirat(int(target.dir.Fd()), workloadLeaf, 0755))
	leafFD, err := openAt(target.dir, workloadLeaf, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	fixtureOK(t, err)
	t.Cleanup(func() { leafFD.Close() })
	cfg.Leaf, cfg.TargetID, cfg.BystandID = pin(t, leafFD), target.stamp.ID, byScope.stamp.ID
	leaf := &Cgroup{dir: leafFD, pin: cfg.Leaf, run: run}
	t.Logf("pinned workload leaf %s/%s device=%d inode=%d", cfg.Target, workloadLeaf, cfg.Leaf.Device, cfg.Leaf.Inode)
	local, remote := socketFiles(t)
	witnessConn := unixConn(t, local)
	fixtureOK(t, witnessConn.SetDeadline(limit))
	witnessListener, err := listener.File()
	fixtureOK(t, err)
	t.Cleanup(func() { witnessListener.Close() })
	witness := fixtureCommand(t, "witness", cfg, exe)
	witness.ExtraFiles = []*os.File{remote, witnessListener, by}
	witnessDone := startFixture(t, dir, witness, "witness")
	remote.Close()
	witnessListener.Close()
	fixtureOK(t, fixtureExpect(witnessConn, "witness-ready"))
	fixtureOK(t, fixtureJSON(anchorConn, fixturePlacement{cfg.TargetID, cfg.Leaf}))
	fixtureOK(t, fixtureExpect(anchorConn, "parent-exited-zero"))

	var before witnessSample
	files, err := fixtureReceived(witnessConn, 1, &before, nil)
	fixtureOK(t, err)
	descendant := files[0]
	defer descendant.Close()
	t.Logf("witness after normal parent exit: %+v", before)
	observedPID, err := requireFixtureMember(descendant, cfg.Target+"/"+workloadLeaf)
	fixtureOK(t, err)
	if before.Descendant != observedPID || before.Witness == "" || before.Witness == cfg.Target ||
		strings.HasPrefix(before.Witness, cfg.Target+"/") {
		t.Fatal("wrong witness or descendant identity")
	}
	fixtureOK(t, validateWitnessSample(before, false))
	fixtureOK(t, target.kill(ctx, leaf, descendant))
	t.Log("production metadata O_PATH write returned EBADF; ordinary writer retained O_WRONLY|O_NONBLOCK")
	t.Log("wrote exactly 1 to the original workload leaf cgroup.kill")
	fixtureOK(t, fixtureJSON(witnessConn, "observe-terminal"))
	var after witnessSample
	fixtureOK(t, fixtureRead(witnessConn, &after))
	t.Logf("witness after cgroup.kill: %+v", after)
	fixtureOK(t, validateWitnessSample(after, true))
	if after.Parent != before.Parent || after.Descendant != before.Descendant ||
		after.Bystander != before.Bystander || after.Witness != before.Witness {
		t.Fatal("terminal witness identities changed")
	}
	fixtureOK(t, awaitFixtureProcess(ctx, witnessDone))

	fixtureOK(t, fixtureAction(target.stamp, leaf.pin, func() (fixtureStamp, Identity, error) {
		return target.observeLeaf(ctx, leaf)
	}, func() error {
		empty, err := leaf.Empty()
		if err != nil || !empty {
			return fmt.Errorf("%w: cleanup requires original recursive emptiness (%v)", ErrUnverified, err)
		}
		return unlink(target.dir, workloadLeaf, true)
	}))
	for _, holder := range []struct {
		scope fixtureScope
		conn  *net.UnixConn
		pidfd *os.File
		done  <-chan error
	}{{target, anchorConn, anchor, anchorDone}, {byScope, byConn, by, byDone}} {
		current, err := holder.scope.current(ctx)
		fixtureOK(t, err)
		if current != holder.scope.stamp {
			t.Fatal("refusing release of unverified scope generation")
		}
		_, err = requireFixtureMember(holder.pidfd, holder.scope.stamp.Path)
		fixtureOK(t, err)
		fixtureOK(t, fixtureJSON(holder.conn, "release"))
		fixtureOK(t, awaitFixtureProcess(ctx, holder.done))
		fixtureOK(t, fixtureGone(ctx, holder.scope))
		values, err := m.properties(ctx, true, holder.scope.unit, "LoadState,ActiveState,ControlGroup,InvocationID")
		t.Logf("cleanup: %s original cgroup gone; user manager reports %v err=%v", holder.scope.unit, values, err)
		if values["ActiveState"] == "active" || (values["InvocationID"] != "" &&
			values["InvocationID"] != strings.Repeat("0", 32) && values["InvocationID"] != holder.scope.stamp.Invocation) {
			t.Fatal("unexpected active or successor scope at cleanup; preserved")
		}
	}
}
