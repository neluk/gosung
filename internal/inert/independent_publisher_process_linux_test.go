//go:build linux && amd64 && cgo

package inert

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"gosung/internal/lease"
)

const witnessOpt = "GOSUNG_RUN_INDEPENDENT_PUBLISHER_WITNESS"

type witnessBinding struct {
	Run                                        Run
	Supervisor, Observer, Publisher, Workload  Process
	SupervisorUnit, WatchdogUnit, WorkloadUnit string
	WatchdogInvocation, WorkloadInvocation     string
	Pipe                                       Identity
	Leaves, Events                             [2]Identity // workload, then watchdog
}

func (b witnessBinding) digest() string {
	data, _ := json.Marshal(b)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

type witnessPacket struct{ Kind, Binding, Challenge string }

func (p witnessPacket) with(kind string) witnessPacket { p.Kind = kind; return p }

func expectWitnessPacket(c *net.UnixConn, want witnessPacket) error {
	var got witnessPacket
	if err := fixtureRead(c, &got); err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: expected %q, got %+v", ErrUnverified, want.Kind, got)
	}
	return nil
}

// Require the kernel's per-datagram credentials even if the original peer
// has already exited. A connected socket alone could have been passed on.
func witnessReceipt(c *net.UnixConn, sender Process) (witnessPacket, error) {
	var body [1024]byte
	control := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
	n, k, flags, _, err := c.ReadMsgUnix(body[:], control)
	if err != nil {
		return witnessPacket{}, err
	}
	messages, err := syscall.ParseSocketControlMessage(control[:k])
	if err != nil {
		return witnessPacket{}, err
	}
	valid := false
	for _, m := range messages {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SCM_RIGHTS {
			rights, _ := syscall.ParseUnixRights(&m)
			for _, fd := range rights {
				syscall.Close(fd)
			}
		}
		cred, err := syscall.ParseUnixCredentials(&m)
		if err == nil && int(cred.Pid) == sender.PID && cred.Uid == uint32(os.Getuid()) && cred.Gid == uint32(os.Getgid()) {
			valid = true
		}
	}
	if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || len(messages) != 1 || !valid {
		return witnessPacket{}, ErrUnverified
	}
	var packet witnessPacket
	err = json.Unmarshal(body[:n], &packet)
	return packet, err
}

func witnessPeer(t *testing.T, c *net.UnixConn) (*os.File, *syscall.Ucred, Process) {
	t.Helper()
	f, cred, err := Peer(c)
	fixtureOK(t, err)
	t.Cleanup(func() { f.Close() })
	p, err := ObserveProcess(f)
	fixtureOK(t, err)
	if cred.Uid != uint32(os.Getuid()) || cred.Gid != uint32(os.Getgid()) {
		t.Fatal("foreign peer credentials")
	}
	return f, cred, p
}

func witnessFD(t *testing.T, c *net.UnixConn) int {
	raw, err := c.SyscallConn()
	fixtureOK(t, err)
	var fd int
	fixtureOK(t, raw.Control(func(n uintptr) { fd = int(n) }))
	return fd
}

// Account for inherited descriptors in addition to testing effective authority.
// The observer is spawned before the publisher pipe is created. The only
// writable regular files across exec may be stdout/stderr on its private log.
func witnessStartupFDs(dir string, enroll, report int) error {
	fds, err := os.Open("/proc/self/fd")
	if err != nil {
		return err
	}
	defer fds.Close()
	names, err := fds.Readdirnames(-1)
	if err != nil {
		return err
	}
	// Go's runtime keeps its current cgroup v2 CPU quota open for reading.
	group, err := fixtureGroup(os.Getpid())
	if err != nil {
		return err
	}
	quota := filepath.Join("/sys/fs/cgroup", group, "cpu.max")
	log, err := os.Stat(filepath.Join(dir, "observer.log"))
	if err != nil {
		return err
	}
	for _, name := range names {
		n, err := strconv.Atoi(name)
		if err != nil {
			return err
		}
		path := filepath.Join("/proc/self/fd", name)
		switch n {
		case int(fds.Fd()), enroll, report:
			continue
		case 0:
			flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, 0, syscall.F_GETFL, 0)
			link, err := os.Readlink(path)
			if e != 0 || err != nil || flags&syscall.O_ACCMODE != syscall.O_RDONLY || !strings.HasPrefix(link, "pipe:[") {
				return fmt.Errorf("unexpected observer stdin")
			}
		case 1, 2:
			got, err := os.Stat(path)
			if err != nil || !os.SameFile(log, got) {
				return fmt.Errorf("unexpected observer log descriptor %d", n)
			}
		default:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			switch link {
			case quota:
				var fs syscall.Statfs_t
				flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(n), syscall.F_GETFL, 0)
				if e != 0 || flags&(syscall.O_ACCMODE|oPath) != syscall.O_RDONLY || syscall.Fstatfs(n, &fs) != nil || fs.Type != cgroupV2 {
					return fmt.Errorf("invalid runtime quota descriptor %d", n)
				}
			case "anon_inode:[pidfd]", "anon_inode:[eventpoll]", "anon_inode:[eventfd]":
			default:
				return fmt.Errorf("unexpected startup descriptor %d: %s", n, link)
			}
		}
	}
	return nil
}

// Apply a test-process-only, default-deny seccomp filter using the same NNP
// and TSYNC mechanism as the inert image filter. Both connected seqpacket
// sockets remain pinned in their fd slots. sendto permits only their existing
// peers. recvmsg can import rights only from the enrollment endpoint.
// Read-only procfs opens support the existing pidfd/process validator.
// No write syscall, shared writable mapping, executable launch or socket creation
// is available. Race/runtime mappings must be anonymous and private.
func confineWitness(enroll, report int, sealed bool) error {
	const deny = 0x50000 | uint32(syscall.EPERM)
	const allow = 0x7fff0000
	load := func(offset uint32) syscall.SockFilter { return syscall.SockFilter{Code: 0x20, K: offset} }
	ret := func(k uint32) syscall.SockFilter { return syscall.SockFilter{Code: 6, K: k} }
	eq := func(k uint32, yes, no uint8) syscall.SockFilter {
		return syscall.SockFilter{Code: 0x15, K: k, Jt: yes, Jf: no}
	}
	code := []syscall.SockFilter{load(4), eq(0xc000003e, 1, 0), ret(0x80000000), load(0)}
	rule := func(n uint32, body ...syscall.SockFilter) {
		code = append(code, eq(n, 0, uint8(len(body))))
		code = append(code, body...)
	}
	for _, n := range []uint32{syscall.SYS_READ, syscall.SYS_PREAD64, syscall.SYS_LSEEK, syscall.SYS_FSTAT, syscall.SYS_NEWFSTATAT, syscall.SYS_STAT,
		syscall.SYS_READLINK, syscall.SYS_READLINKAT, syscall.SYS_FSTATFS, syscall.SYS_POLL, syscall.SYS_PPOLL, syscall.SYS_EPOLL_CTL,
		syscall.SYS_EPOLL_PWAIT, syscall.SYS_EPOLL_WAIT, 441, // epoll_pwait2
		syscall.SYS_FUTEX, syscall.SYS_CLOCK_GETTIME, syscall.SYS_NANOSLEEP, syscall.SYS_CLOCK_NANOSLEEP, syscall.SYS_SCHED_YIELD,
		syscall.SYS_MPROTECT, syscall.SYS_MUNMAP, syscall.SYS_MADVISE, syscall.SYS_BRK, syscall.SYS_RT_SIGPROCMASK, syscall.SYS_RT_SIGRETURN,
		syscall.SYS_GETUID, syscall.SYS_GETPID, syscall.SYS_GETTID, syscall.SYS_EXIT, syscall.SYS_EXIT_GROUP} {
		rule(n, ret(allow))
	}
	if !sealed {
		rule(syscall.SYS_OPENAT, load(32), syscall.SockFilter{Code: 0x45, K: ^uint32(syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_LARGEFILE), Jf: 1}, ret(deny), ret(allow))
		rule(syscall.SYS_RECVMSG, load(16), eq(uint32(enroll), 1, 0), ret(deny), ret(allow))
		// A second TSYNC filter can only narrow this policy.
		rule(317, load(16), eq(1, 0, 2), load(24), eq(1, 1, 0), ret(deny), ret(allow))
	}
	rule(syscall.SYS_FCNTL, load(24), eq(syscall.F_GETFL, 3, 0), eq(syscall.F_GETFD, 2, 0), eq(syscall.F_DUPFD_CLOEXEC, 1, 0), ret(deny), ret(allow))
	rule(syscall.SYS_MMAP, load(40), syscall.SockFilter{Code: 0x54, K: syscall.MAP_ANON | 3}, eq(syscall.MAP_ANON|syscall.MAP_PRIVATE, 1, 0), ret(deny), ret(allow))
	rule(syscall.SYS_CLOSE, load(16), eq(uint32(enroll), 1, 0), eq(uint32(report), 0, 1), ret(deny), ret(allow))
	rule(syscall.SYS_SENDTO, load(16), eq(uint32(enroll), 1, 0), eq(uint32(report), 0, 4), load(48), eq(0, 0, 2), load(52), eq(0, 1, 0), ret(deny), ret(allow))
	code = append(code, ret(deny))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !sealed {
		if _, _, e := syscall.Syscall6(syscall.SYS_PRCTL, 38, 1, 0, 0, 0, 0); e != 0 {
			return e
		}
	}
	prog := syscall.SockFprog{Len: uint16(len(code)), Filter: &code[0]}
	tid, _, e := syscall.Syscall(317, 1, 1, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(code)
	if e != 0 {
		return e
	}
	if tid != 0 {
		return ErrUnverified
	}
	return nil
}

func witnessSend(fd int, p witnessPacket) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return syscall.Sendto(fd, b, syscall.MSG_NOSIGNAL, nil)
}

func deniedWitnessOperations(pid int, marker, leaf, actuator string, sock int) error {
	// All probes are harmless if unexpectedly permitted. Never send a
	// nonzero signal, write a control file, or issue a bus/actuator request.
	if syscall.Kill(pid, 0) != syscall.EPERM {
		return fmt.Errorf("signal permission probe")
	}
	fd, e := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if e == nil {
		syscall.Close(fd)
	}
	if e != syscall.EPERM {
		return fmt.Errorf("new manager socket: %v", e)
	}
	for _, path := range []string{fmt.Sprintf("/run/user/%d/bus", os.Getuid()), actuator} {
		if e := syscall.Connect(sock, &syscall.SockaddrUnix{Name: path}); e != syscall.EPERM {
			return fmt.Errorf("connect %s: %v", path, e)
		}
	}
	for _, path := range []string{marker, leaf + "/cgroup.procs"} {
		fd, e := syscall.Open(path, syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
		if e == nil {
			syscall.Close(fd)
		}
		if e != syscall.EPERM {
			return fmt.Errorf("writable open %s: %v", path, e)
		}
	}
	return nil
}

func witnessEmpty(f *os.File) (bool, error) {
	var data [4097]byte
	n, err := syscall.Pread(int(f.Fd()), data[:], 0)
	if err != nil {
		return false, err
	}
	return population(data[:n])
}

func validateWitnessFiles(b witnessBinding, f []*os.File) (*PublisherWitness, error) {
	if len(f) != 6 || b.Leaves[0] == b.Leaves[1] || b.Events[0] == b.Events[1] {
		return nil, ErrUnverified
	}
	for i := 0; i < 2; i++ {
		for j, id := range []Identity{b.Leaves[i], b.Events[i]} {
			file := f[2+2*i+j]
			flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_GETFL, 0)
			var st syscall.Stat_t
			want := uint32(syscall.S_IFDIR)
			if j == 1 {
				want = syscall.S_IFREG
			}
			if e != 0 || flags&(oPath|syscall.O_ACCMODE) != 0 || syscall.Fstat(int(file.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != want || verifyCgroup(file, id) != nil {
				return nil, ErrUnverified
			}
		}
		empty, err := witnessEmpty(f[3+2*i])
		if err != nil || empty {
			return nil, fmt.Errorf("expected populated original leaf %d: %w", i, ErrUnverified)
		}
	}
	return ObservePublisher(b.Run, f[0], b.Publisher, f[1], b.Pipe)
}

func runIndependentObserver(t *testing.T, dir string, end time.Time, control *net.UnixConn, b witnessBinding) {
	enrollment := fixtureDial(t, filepath.Join(dir, "enroll"), end)
	_, creds, supervisor := witnessPeer(t, enrollment)
	if supervisor != b.Supervisor {
		t.Fatal("wrong supervisor incarnation")
	}
	fixtureOK(t, passCredentials(enrollment))
	enroll, report := witnessFD(t, enrollment), witnessFD(t, control)
	fixtureOK(t, witnessStartupFDs(dir, enroll, report))
	challenge := witnessPacket{"enroll", b.digest(), lease.NewToken()}
	err := observeOriginalPublisher(dir, end, enrollment, creds, enroll, report, b, challenge)
	if err != nil {
		_ = witnessSend(report, challenge.with("failure: "+err.Error()))
		os.Exit(2)
	}
	os.Exit(0) // no testing output or cleanup outside the observer allowlist
}

func observeOriginalPublisher(dir string, end time.Time, enrollment *net.UnixConn, creds *syscall.Ucred, enroll, report int, b witnessBinding, challenge witnessPacket) error {
	if err := confineWitness(enroll, report, false); err != nil {
		return err
	}
	if err := deniedWitnessOperations(b.Supervisor.PID, filepath.Join(dir, custodyFile), "/sys/fs/cgroup"+witnessProcessGroup(b.Publisher), filepath.Join(dir, "actuator"), report); err != nil {
		return err
	}
	if err := witnessSend(enroll, challenge); err != nil {
		return err
	}
	var offer witnessPacket
	f, err := fixtureReceived(enrollment, 6, &offer, creds)
	if err != nil {
		return fmt.Errorf("six descriptors: %w", err)
	}
	defer func() {
		for _, fd := range f {
			fd.Close()
		}
	}()
	if offer != challenge {
		return ErrUnverified
	}
	w, err := validateWitnessFiles(b, f)
	if err != nil {
		return fmt.Errorf("original objects: %w", err)
	}
	defer w.Close()
	if _, _, e := syscall.Syscall6(424, f[0].Fd(), 0, 0, 0, 0, 0); e != syscall.EPERM {
		return fmt.Errorf("pidfd signal probe: %v", e)
	}
	for _, i := range []int{2, 4} {
		fd, e := syscall.Openat(int(f[i].Fd()), "cgroup.kill", syscall.O_WRONLY, 0)
		if e == nil {
			syscall.Close(fd)
		}
		if e != syscall.EPERM {
			return fmt.Errorf("relative cgroup mutation: %v", e)
		}
	}
	if err := confineWitness(enroll, report, true); err != nil {
		return err
	}
	if _, _, e := syscall.Syscall(syscall.SYS_RECVMSG, uintptr(enroll), 0, syscall.MSG_DONTWAIT); e != syscall.EPERM {
		return fmt.Errorf("enrollment channel still accepts rights: %v", e)
	}
	if err := witnessSend(report, challenge.with("custody")); err != nil {
		return err
	}
	if err := witnessSend(enroll, challenge.with("custody")); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	held := false
	return waitFixture(ctx, func() (bool, error) {
		exited, err := pollExit(w.process)
		if !exited || err != nil {
			return false, err
		}
		for _, i := range []int{3, 5} {
			empty, err := witnessEmpty(f[i])
			if !empty || err != nil {
				return false, err
			}
		}
		mask, err := pollEvents(w.reader, 0)
		if err != nil {
			return false, err
		}
		if mask == 0 {
			if !held {
				held = true
				return false, witnessSend(report, challenge.with("writer-held"))
			}
			return false, nil
		}
		if !held || mask != 16 || !w.closed() {
			return false, ErrUnverified
		}
		return true, witnessSend(report, challenge.with("observed-terminal"))
	})
}

func witnessProcessGroup(p Process) string {
	return strings.TrimSuffix(strings.TrimPrefix(p.Cgroup, "0::"), "\n")
}

func TestIndependentPublisherProcess(t *testing.T) {
	role, dir := os.Getenv("IW_ROLE"), os.Getenv("IW_DIR")
	if os.Getenv(witnessOpt) != "1" || role == "" {
		t.Skip("native witness child only")
	}
	end, err := time.Parse(time.RFC3339Nano, os.Getenv("IW_END"))
	fixtureOK(t, err)
	if time.Until(end) <= 0 || time.Until(end) > time.Minute || os.Getuid() == 0 {
		t.Fatal("invalid native child context")
	}
	if role == "holder" {
		member := os.Getenv("IW_MEMBER")
		if member != "workload" && member != "watchdog" {
			t.Fatal("invalid scope child")
		}
		path, err := fixtureGroup(os.Getpid())
		fixtureOK(t, err)
		want := fmt.Sprintf("/user.slice/user-%d.slice/user@%d.service/app.slice/%s", os.Getuid(), os.Getuid(), os.Getenv("IW_UNIT"))
		if path != want {
			t.Fatal("unexpected delegated scope", path)
		}
		root, err := openFixtureGroup(path)
		fixtureOK(t, err)
		defer root.Close()
		fixtureOK(t, syscall.Mkdirat(int(root.Fd()), "original", 0700))
		leaf, err := openAt(root, "original", syscall.O_DIRECTORY, true)
		fixtureOK(t, err)
		defer leaf.Close()
		exe, err := os.Executable()
		fixtureOK(t, err)
		cmd := exec.Command(exe, "-test.run=^TestIndependentPublisherProcess$", "-test.timeout=65s")
		cmd.Env = append(os.Environ(), "IW_ROLE="+member)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(leaf.Fd())}
		fixtureOK(t, cmd.Start())
		_, err = io.Copy(io.Discard, os.Stdin)
		fixtureOK(t, err)
		fixtureOK(t, cmd.Wait())
		return
	}
	var l *net.UnixListener
	switch role {
	case "supervisor":
		l = fixtureListener(t, filepath.Join(dir, "enroll"), end)
	case "watchdog":
		l = fixtureListener(t, filepath.Join(dir, "publish"), end)
	}
	control := fixtureDial(t, filepath.Join(dir, "control"), end)
	_, _, controller := witnessPeer(t, control)
	if strconv.Itoa(controller.PID) != os.Getenv("IW_PARENT") {
		t.Fatal("wrong controller")
	}
	fixtureOK(t, fixtureJSON(control, role))
	if role == "workload" || role == "bystander" {
		fixtureOK(t, fixtureExpect(control, "finish"))
		return
	}
	var b witnessBinding
	fixtureOK(t, fixtureRead(control, &b))
	if !b.Run.valid() {
		t.Fatal("invalid current run")
	}
	switch role {
	case "observer":
		runIndependentObserver(t, dir, end, control, b)
	case "watchdog":
		c := acceptFixture(t, l, end)
		challenge := lease.NewToken()
		fixtureOK(t, fixtureJSON(c, challenge))
		expect := ExpectedTransfer{Message: Transfer{1, b.Run, challenge, PublisherHandle}, PeerUID: uint32(os.Getuid()), PeerGID: uint32(os.Getgid()), Peer: b.Supervisor, Object: b.Pipe}
		writer, err := NewReceiver(expect).Receive(c)
		fixtureOK(t, err)
		defer writer.Close()
		fixtureOK(t, fixtureJSON(control, "writer-received"))
		fixtureOK(t, fixtureExpect(control, "finish"))
	case "supervisor":
		var label string
		f, err := fixtureReceived(control, 7, &label, nil)
		fixtureOK(t, err)
		if label != "custody-source" {
			t.Fatal("invalid source")
		}
		defer func() {
			for _, file := range f {
				file.Close()
			}
		}()
		c := acceptFixture(t, l, end)
		fixtureOK(t, l.Close())
		_, _, p := witnessPeer(t, c)
		if p != b.Observer {
			t.Fatal("wrong observer")
		}
		var offer witnessPacket
		fixtureOK(t, fixtureRead(c, &offer))
		if offer.Kind != "enroll" || offer.Binding != b.digest() || !lease.ValidToken(offer.Challenge) {
			t.Fatal("invalid enrollment challenge")
		}
		fixtureOK(t, passCredentials(c))
		fixtureOK(t, fixtureJSON(c, offer, f[:6]...))
		got, err := witnessReceipt(c, b.Observer)
		fixtureOK(t, err)
		if got != offer.with("custody") {
			t.Fatal("wrong custody receipt", got)
		}
		fixtureOK(t, fixtureJSON(control, offer.with("custody")))
		// Controller confirms its independent record before transfer.
		fixtureOK(t, fixtureExpect(control, "transfer"))
		pub := fixtureDial(t, filepath.Join(dir, "publish"), end)
		_, _, p = witnessPeer(t, pub)
		if p != b.Publisher {
			t.Fatal("wrong publisher")
		}
		var nonce string
		fixtureOK(t, fixtureRead(pub, &nonce))
		if !lease.ValidToken(nonce) {
			t.Fatal("bad writer challenge")
		}
		fixtureOK(t, TransferPublisher(pub, Transfer{1, b.Run, nonce, PublisherHandle}, f[6]))
		// Failures/EOF cannot turn this into a successful supervisor death test.
		t.Fatal("supervisor left death barrier", fixtureExpect(control, "unreachable"))
	default:
		t.Fatal("unexpected fixture role", role)
	}
}
