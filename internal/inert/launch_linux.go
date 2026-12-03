//go:build linux && amd64

package inert

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"gosung/internal/lease"
)

// Set at build time for the protected installation. Empty pins fail closed.
var releaseBinDevice, releaseBinInode string
var releaseStateDevice, releaseStateInode string

// Only operator-provisioned files below the fixed protected release directory.
func launchConfig(parent, name string) ([]byte, error) {
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for _, part := range []string{"var", "lib", "gosung-phase2b2c3", parent, name} {
		flags := syscall.O_RDONLY | syscall.O_DIRECTORY
		if part == name {
			flags = syscall.O_RDONLY | syscall.O_NONBLOCK
		}
		f, err := openAt(dir, part, flags, false)
		dir.Close()
		if err != nil {
			return nil, err
		}
		var st syscall.Stat_t
		if syscall.Fstat(int(f.Fd()), &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 ||
			(part == name && (st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Size > 2048)) {
			f.Close()
			return nil, ErrUnverified
		}
		if part == parent {
			device, inode := releaseStateDevice, releaseStateInode
			if parent == "bin" {
				device, inode = releaseBinDevice, releaseBinInode
			}
			if fmt.Sprint(st.Dev) != device || fmt.Sprint(st.Ino) != inode {
				f.Close()
				return nil, ErrUnverified
			}
		}
		dir = f
	}
	defer dir.Close()
	data, err := io.ReadAll(io.LimitReader(dir, 2049))
	if len(data) > 2048 {
		return nil, ErrUnverified
	}
	return data, err
}

type imagePin struct {
	ID     Identity
	Size   int64
	Digest string
}

func imageManifest() (imagePin, error) {
	var pin imagePin
	data, err := launchConfig("bin", "launch.manifest")
	if err != nil {
		return pin, err
	}
	if n, err := fmt.Sscan(string(data), &pin.ID.Device, &pin.ID.Inode, &pin.Size, &pin.Digest); n != 4 || err != nil ||
		fmt.Sprintf("%d %d %d %s\n", pin.ID.Device, pin.ID.Inode, pin.Size, pin.Digest) != string(data) {
		return pin, ErrUnverified
	}
	return pin, nil
}
func (p imagePin) verify(file *os.File, owner uint32, protected func(*os.File) bool) error {
	var st syscall.Stat_t
	if syscall.Fstat(int(file.Fd()), &st) != nil || identity(st) != p.ID || st.Size != p.Size || p.Size <= 0 || p.Size > 128<<20 ||
		st.Uid != owner || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&06022 != 0 || st.Mode&0111 == 0 || !protected(file) {
		return ErrUnverified
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_GETFL, 0)
	if errno != 0 || flags&(oPath|syscall.O_ACCMODE) != syscall.O_RDONLY {
		return ErrUnverified
	}
	binary, err := elf.NewFile(io.NewSectionReader(file, 0, p.Size))
	if err != nil || binary.Class != elf.ELFCLASS64 || binary.Machine != elf.EM_X86_64 || binary.Type != elf.ET_EXEC || binary.Data != elf.ELFDATA2LSB {
		return ErrUnverified
	}
	for _, ph := range binary.Progs {
		if ph.Type == elf.PT_INTERP {
			return ErrUnverified
		}
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, p.Size))
	if err != nil || n != p.Size || hex.EncodeToString(hash.Sum(nil)) != p.Digest {
		return ErrUnverified
	}
	return nil
}
func immutableImage(f *os.File) bool {
	var attrs uintptr
	const getFlags = 0x80086601 // FS_IOC_GETFLAGS on AMD64
	_, _, err := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), getFlags, uintptr(unsafe.Pointer(&attrs)))
	if err == 0 && attrs&0x100000 != 0 {
		return true
	}
	seals, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), 1034, 0) // F_GET_SEALS
	return errno == 0 && seals&15 == 15
}

type launchRole struct {
	name     string
	uid, gid uint32
}

var supervisorRole = launchRole{"supervisor", 271820107, 271820106}
var gateRoles = []launchRole{{"watchdog", 271820103, 271820105}, {"chrome", 271820104, 271820104}}

func (r launchRole) unit() string { return "gosung2b2c1-" + r.name + ".service" }
func (r launchRole) group() string {
	return "0::/system.slice/system-gosung2b2c1.slice/" + r.unit() + "\n"
}

// The independent reservation fixes the current run and each distinct unit
// incarnation. This read-only claim has no provisioning or lease authority.
var ErrNoLaunchClaim = errors.New("no operator launch reservation")
var ErrStaleLaunchClaim = errors.New("reservation belongs to a predecessor invocation")

type launchClaim struct {
	Run                          Run
	Supervisor, Watchdog, Chrome string
	Limits                       WatchLimits
}

func readLaunchClaim() (launchClaim, error) {
	var c launchClaim
	data, err := launchConfig("state", "launch.run")
	if err != nil {
		return c, err
	}
	return decodeLaunchClaim(data)
}

func decodeLaunchClaim(data []byte) (launchClaim, error) {
	var c launchClaim
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || !c.Run.valid() || !validWatchLimits(c.Limits) ||
		!lease.ValidToken(c.Supervisor) || !lease.ValidToken(c.Chrome) || !lease.ValidToken(c.Watchdog) ||
		c.Supervisor == c.Chrome || c.Supervisor == c.Watchdog || c.Chrome == c.Watchdog {
		return c, ErrUnverified
	}
	return c, nil
}
func (c launchClaim) invocation(r launchRole) string {
	switch r.name {
	case "supervisor":
		return c.Supervisor
	case "watchdog":
		return c.Watchdog
	case "chrome":
		return c.Chrome
	}
	return ""
}

type launchFrame struct {
	Version                 int
	Run                     Run
	Unit, Invocation, Nonce string
}
type launchObjects struct{ image, pid *os.File }

func (h launchObjects) close() { h.image.Close(); h.pid.Close() }
func inheritedLaunch() (launchObjects, error) {
	syscall.CloseOnExec(4)
	syscall.CloseOnExec(5)
	h := launchObjects{os.NewFile(4, "launch-image"), os.NewFile(5, "launch-pidfd")}
	pin, err := imageManifest()
	if err == nil {
		err = pin.verify(h.image, 0, immutableImage)
	}
	p, pe := livePID(h.pid)
	var self syscall.Stat_t
	// The target itself can observe the kernel's actual post-exec image.
	var mount syscall.Statfs_t
	const readonly, noexec = 1, 8
	if err != nil || pe != nil || p != os.Getpid() || syscall.Stat("/proc/self/exe", &self) != nil || identity(self) != pin.ID ||
		syscall.Fstatfs(int(h.image.Fd()), &mount) != nil || mount.Flags&(readonly|noexec) != readonly {
		h.close()
		return launchObjects{}, ErrUnverified
	}
	return h, nil
}

type VerifiedLaunch struct {
	objects launchObjects
	process Process
	run     Run
	current func() error
}

func (e *VerifiedLaunch) Close() { e.objects.close() }
func (e *VerifiedLaunch) observe(handle *os.File) (Process, error) {
	if e.current == nil || e.current() != nil {
		return Process{}, ErrUnverified
	}
	p, err := livePID(handle)
	if err != nil {
		return Process{}, err
	}
	other, err := livePID(e.objects.pid)
	if err != nil || p != other || p != e.process.PID {
		return Process{}, ErrUnverified
	}
	cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", p))
	again, lastErr := livePID(handle)
	if err != nil || lastErr != nil || again != p || string(cg) != e.process.Cgroup {
		return Process{}, ErrUnverified
	}
	return e.process, nil
}

type launchVerifier struct {
	role      launchRole
	claim     launchClaim
	pin       imagePin
	owner     uint32
	group     string
	lookup    func(*os.File) (managerIdentity, error)
	protected func(*os.File) bool
	current   func() error
	peerLabel string
}

func nativeVerifier(r launchRole, c launchClaim, p imagePin) launchVerifier {
	return launchVerifier{r, c, p, 0, r.group(), func(f *os.File) (managerIdentity, error) { return lookupManager(managerEndpoint, f, true) }, immutableImage, func() error { return confirmClaim(c) }, "gosung2b2c3-" + r.name}
}

// Authenticate the peer profile independently of the role's own startup
// assertion. SO_PEERSEC describes the creator on a role-created endpoint.
func peerSecurityLabel(conn *net.UnixConn) (string, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return "", err
	}
	var label [512]byte
	size := uint32(len(label))
	var errno syscall.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, syscall.SO_PEERSEC, uintptr(unsafe.Pointer(&label[0])), uintptr(unsafe.Pointer(&size)), 0)
	})
	if err != nil {
		return "", err
	}
	if errno != 0 {
		return "", errno
	}
	if size == 0 || size > uint32(len(label)) {
		return "", ErrUnverified
	}
	return strings.TrimSuffix(string(bytes.TrimSuffix(label[:size], []byte{0})), " (enforce)"), nil
}
func (v launchVerifier) peer(conn *net.UnixConn) (*os.File, Process, error) {
	handle, creds, err := Peer(conn)
	if err != nil {
		return nil, Process{}, err
	}
	label, labelErr := peerSecurityLabel(conn)
	if labelErr != nil || label != v.peerLabel {
		handle.Close()
		return nil, Process{}, errors.Join(ErrUnverified, labelErr)
	}
	p, err := v.check(handle)
	if err != nil || creds.Uid != v.role.uid || creds.Gid != v.role.gid {
		handle.Close()
		return nil, Process{}, errors.Join(ErrUnverified, err)
	}
	return handle, p, nil
}
func (v launchVerifier) check(handle *os.File) (Process, error) {
	pid, err := livePID(handle)
	if err != nil {
		return Process{}, err
	}
	m, err := v.lookup(handle)
	if err != nil {
		return Process{}, err
	}
	if m.Unit != v.role.unit() || m.Invocation != v.claim.invocation(v.role) || int(m.MainPID) != pid {
		return Process{}, ErrUnverified
	}
	root := fmt.Sprintf("/proc/%d/", pid)
	start, err := procStart(root + "stat")
	if err != nil {
		return Process{}, err
	}
	cg, err := os.ReadFile(root + "cgroup")
	if err != nil || string(cg) != v.group {
		return Process{}, ErrUnverified
	}
	if again, err := livePID(handle); err != nil || again != pid {
		return Process{}, ErrUnverified
	}
	return Process{pid, start, string(cg), v.pin.ID}, nil
}

// Both parties retain an exclusive, authenticated endpoint. Only the fixed
// post-exec entry answers a fresh challenge. No receipt can choose the pin,
// manager identity, executable, target PID or current run.
func (v launchVerifier) receive(conn *net.UnixConn) (*VerifiedLaunch, error) {
	if !v.claim.Run.valid() {
		return nil, ErrUnverified
	}
	handle, before, err := v.peer(conn)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	frame := launchFrame{1, v.claim.Run, v.role.unit(), v.claim.invocation(v.role), lease.NewToken()}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var optErr error
	if err := raw.Control(func(fd uintptr) { optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1) }); err != nil || optErr != nil {
		return nil, errors.Join(err, optErr)
	}
	defer raw.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 0) })
	body, _ := json.Marshal(frame)
	if n, err := conn.Write(body); err != nil || n != len(body) {
		return nil, errors.Join(io.ErrShortWrite, err)
	}
	response, files, err := receiveFilesFrom(conn, 2, &syscall.Ucred{Pid: int32(before.PID), Uid: v.role.uid, Gid: v.role.gid})
	if err != nil {
		return nil, err
	}
	objects := launchObjects{files[1], files[0]}
	if !bytes.Equal(response, body) {
		objects.close()
		return nil, ErrUnverified
	}
	if err = v.pin.verify(objects.image, v.owner, v.protected); err != nil {
		objects.close()
		return nil, err
	}
	after, err := v.check(objects.pid)
	original, pe := livePID(handle)
	if err != nil || after != before || pe != nil || original != before.PID {
		objects.close()
		return nil, errors.Join(ErrUnverified, err)
	}
	if err := v.current(); err != nil {
		objects.close()
		return nil, err
	}
	return &VerifiedLaunch{objects, before, v.claim.Run, v.current}, nil
}
func (h launchObjects) answer(conn *net.UnixConn, r launchRole, c launchClaim) error {
	buf := make([]byte, 1024)
	n, _, flags, _, err := conn.ReadMsgUnix(buf, nil)
	if err != nil || flags&(syscall.MSG_CTRUNC|syscall.MSG_TRUNC) != 0 {
		return ErrUnverified
	}
	var frame launchFrame
	if json.Unmarshal(buf[:n], &frame) != nil || !lease.ValidToken(frame.Nonce) {
		return ErrUnverified
	}
	want, _ := json.Marshal(launchFrame{1, c.Run, r.unit(), c.invocation(r), frame.Nonce})
	if !bytes.Equal(buf[:n], want) {
		return ErrUnverified
	}
	rights := syscall.UnixRights(int(h.pid.Fd()), int(h.image.Fd()))
	written, oob, err := conn.WriteMsgUnix(want, rights, nil)
	if err != nil || written != len(want) || oob != len(rights) {
		return errors.Join(io.ErrShortWrite, err)
	}
	return nil
}
func deadline(conn *net.UnixConn) error { return conn.SetDeadline(time.Now().Add(3 * time.Second)) }

// ManagedLaunch owns the two startup descriptors for the lifetime of the fixed
// main process. It only performs provenance exchanges; it cannot start a child.
type ManagedLaunch struct {
	handles  launchObjects
	role     launchRole
	sessions []launchSession
	claim    launchClaim
	profile  *Profile
	escrow   *os.File
	recovery bool
	permit   *PublisherWitness
	sequence uint64
}

func OpenManagedLaunch() (*ManagedLaunch, error) {
	var r launchRole
	for _, candidate := range append([]launchRole{supervisorRole}, gateRoles...) {
		if uint32(os.Geteuid()) == candidate.uid && uint32(os.Getegid()) == candidate.gid {
			r = candidate
		}
	}
	label, err := os.ReadFile("/proc/self/attr/current")
	if err != nil || string(bytes.TrimSpace(label)) != "gosung2b2c3-"+r.name+" (enforce)" {
		return nil, ErrUnverified
	}
	if r.name == "" {
		return nil, ErrUnverified
	}
	if err := lockInertImage(); err != nil {
		return nil, err
	}
	h, err := inheritedLaunch()
	if err != nil {
		return nil, err
	}
	return &ManagedLaunch{handles: h, role: r}, nil
}

type launchSession struct {
	conn, channel *net.UnixConn
	peer          *VerifiedLaunch
}

func (s launchSession) close() {
	s.peer.Close()
	s.conn.Close()
	if s.channel != nil {
		s.channel.Close()
	}
}
func (m *ManagedLaunch) Close() {
	for _, s := range m.sessions {
		s.close()
	}
	if m.permit != nil {
		m.permit.Close()
	}
	if m.escrow != nil {
		m.escrow.Close()
	}
	if m.profile != nil {
		// Leave the durable predecessor marker. Closing this reference is
		// deliberately different from settlement and releasing custody.
		m.profile.dir.Close()
		m.profile.state.Close()
	}
	m.handles.close()
}
func toUnix(f *os.File) (*net.UnixConn, error) {
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := conn.(*net.UnixConn)
	if !ok || u.LocalAddr().Network() != "unixpacket" {
		conn.Close()
		return nil, ErrUnverified
	}
	if err = deadline(u); err != nil {
		u.Close()
		return nil, err
	}
	return u, nil
}

// On the manager-created listener, the gate can authenticate the connecting
// supervisor. In the reverse direction use a socketpair created by the gate.
func (m *ManagedLaunch) Gate(conn *net.UnixConn) error {
	if m.role == supervisorRole {
		return ErrUnverified
	}
	c, err := readLaunchClaim()
	if err != nil {
		return err
	}
	pin, err := imageManifest()
	if err != nil {
		return err
	}
	if err = deadline(conn); err != nil {
		return err
	}
	sup := nativeVerifier(supervisorRole, c, pin)
	peer, _, err := sup.peer(conn)
	if err != nil {
		return err
	}
	defer peer.Close()
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	local := os.NewFile(uintptr(pair[0]), "role-private")
	remote := os.NewFile(uintptr(pair[1]), "role-return")
	channel, err := toUnix(local)
	local.Close()
	if err != nil {
		remote.Close()
		return err
	}
	defer channel.Close()
	rights := syscall.UnixRights(int(remote.Fd()))
	n, oob, err := conn.WriteMsgUnix([]byte{1}, rights, nil)
	remote.Close()
	if err != nil || n != 1 || oob != len(rights) {
		return errors.Join(io.ErrShortWrite, err)
	}
	// The supervisor first proves the role, then answers on its own connection.
	if err = m.handles.answer(channel, m.role, c); err != nil {
		return err
	}
	evidence, err := sup.receive(conn)
	if err != nil {
		return err
	}
	if err := confirmClaim(c); err != nil {
		evidence.Close()
		return err
	}
	if _, err := conn.Write([]byte("verified")); err != nil {
		evidence.Close()
		return err
	}
	m.sessions = append(m.sessions, launchSession{conn: conn, peer: evidence})
	if m.role == gateRoles[1] {
		if err := deadline(channel); err != nil {
			return err
		}
		return m.sendProfile(channel, evidence, c)
	}
	return m.publish(conn, evidence, c)
}
func confirmClaim(c launchClaim) error {
	now, err := readLaunchClaim()
	if err != nil || now != c {
		return ErrUnverified
	}
	return nil
}

// ProbeCurrent performs a bounded, receipt-only exchange for an existing
// operator reservation. Missing, old or incomplete claims cannot admit work.
func (m *ManagedLaunch) ProbeCurrent() error {
	if m.role != supervisorRole {
		return ErrUnverified
	}
	if m.recovery {
		return ErrStaleLaunchClaim
	}
	c, err := readLaunchClaim()
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoLaunchClaim
	}
	if err != nil {
		return err
	}
	pin, err := imageManifest()
	if err != nil {
		return err
	}
	self, err := lookupManager(managerEndpoint, m.handles.pid, true)
	if err != nil || self.Unit != m.role.unit() || int(self.MainPID) != os.Getpid() {
		return errors.Join(ErrUnverified, err)
	}
	if self.Invocation != c.Supervisor {
		return ErrStaleLaunchClaim
	}
	own := nativeVerifier(m.role, c, pin)
	if _, err = own.check(m.handles.pid); err != nil {
		return err
	}
	var sessions []launchSession
	committed := false
	defer func() {
		if !committed {
			for _, s := range sessions {
				s.close()
			}
		}
	}()
	for _, r := range gateRoles {
		session, err := m.probeGate(c, r, pin)
		if err != nil {
			return err
		}
		sessions = append(sessions, session)
	}
	if err := m.receiveProfile(sessions[1], c); err != nil {
		return err
	}
	if err := m.startPublisher(sessions[0], c); err != nil {
		return err
	}
	if err := confirmClaim(c); err != nil {
		return err
	}
	m.sessions = append(m.sessions, sessions...)
	m.claim = c
	committed = true
	return nil
}

// ObserveCurrent is only called after complete reciprocal authentication.
// A missing stop claim is normal; any stale grant or lost peer fences the run.
func (m *ManagedLaunch) ObserveCurrent() error {
	if len(m.sessions) == 0 { // An escrow restart remains fenced.
		return nil
	}
	if err := confirmClaim(m.claim); err != nil {
		return err
	}
	if err := m.heartbeat(m.sessions[0].conn, m.claim.Run); err != nil {
		return err
	}
	// Stop the workload before its watchdog when both are requested.
	for i := len(gateRoles) - 1; i >= 0; i-- {
		r := gateRoles[i]
		s := m.sessions[i]
		stop, err := readStopClaim(r, m.claim)
		if errors.Is(err, os.ErrNotExist) {
			if _, err := livePID(s.peer.objects.pid); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		// A scoped write and PID exit are each insufficient proof of
		// recursive quiescence. Retain this exact original leaf until tested.
		scope, err := stopScope(r, stop)
		if err != nil {
			return err
		}
		defer scope.Close()
		if err := m.requestStop(m.claim, r, s, stop); err != nil {
			return err
		}
		expiry := time.Now().Add(500 * time.Millisecond)
		for {
			empty, err := scope.Empty()
			exited, exitErr := pollExit(s.peer.objects.pid)
			if err != nil || exitErr != nil {
				return errors.Join(err, exitErr)
			}
			if exited && empty {
				fmt.Fprintf(os.Stderr, "inert %s scoped stop and original recursive quiescence verified\n", r.name)
				// Closing the authenticated input is the publisher's stop
				// edge when the workload was the direct cgroup.kill target.
				m.sessions[0].conn.Close()
				if err := m.waitForPublisherClosure(); err != nil {
					return err
				}
				return errors.New("inert publisher terminal and original pipe closed; admission fenced")
			}
			if time.Now().After(expiry) {
				return ErrUnverified
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	return nil
}
func (m *ManagedLaunch) probeGate(c launchClaim, r launchRole, pin imagePin) (session launchSession, err error) {
	if err := confirmClaim(c); err != nil {
		return session, err
	}
	conn, err := net.DialTimeout("unixpacket", "/run/gosung-phase2b2c3/gosung2b2c1-"+r.name+".sock", 500*time.Millisecond)
	if err != nil {
		return session, err
	}
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	raw := conn.(*net.UnixConn)
	if err = deadline(raw); err != nil {
		return session, err
	}
	msg, returnFD, err := receiveOne(raw)
	if err != nil {
		return session, err
	}
	defer returnFD.Close()
	if !bytes.Equal(msg, []byte{1}) {
		return session, ErrUnverified
	}
	channel, err := toUnix(returnFD)
	if err != nil {
		return session, err
	}
	defer func() {
		if err != nil || r != gateRoles[1] {
			channel.Close()
		}
	}()
	evidence, err := nativeVerifier(r, c, pin).receive(channel)
	if err != nil {
		return session, err
	}
	defer func() {
		if err != nil {
			evidence.Close()
		}
	}()
	if err = confirmClaim(c); err != nil {
		return session, err
	}
	if err = m.handles.answer(raw, m.role, c); err != nil {
		return session, err
	}
	var ack [16]byte
	n, _, flags, _, err := raw.ReadMsgUnix(ack[:], nil)
	if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || string(ack[:n]) != "verified" {
		return session, ErrUnverified
	}
	if r == gateRoles[1] {
		return launchSession{raw, channel, evidence}, nil
	}
	return launchSession{conn: raw, peer: evidence}, nil
}
