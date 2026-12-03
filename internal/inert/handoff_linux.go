//go:build linux && amd64

package inert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"gosung/internal/lease"
)

type DescriptorKind string

const (
	ProcessHandle   DescriptorKind = "pidfd"
	ProfileHandle   DescriptorKind = "profile"
	PublisherHandle DescriptorKind = "publisher"
)

type Transfer struct {
	Version   int
	Run       Run
	Challenge string
	Kind      DescriptorKind
}

type Process struct {
	PID        int
	Start      string
	Cgroup     string
	Executable Identity
}

// ObserveProcess resolves procfs evidence while the original handle is alive.
// PID numbers are observations only, and are never used as signal targets.
func ObserveProcess(handle *os.File) (Process, error) {
	pid, err := livePID(handle)
	if err != nil {
		return Process{}, err
	}
	root := fmt.Sprintf("/proc/%d/", pid)
	start, err := procStart(root + "stat")
	if err != nil {
		return Process{}, err
	}
	cgroup, err := os.ReadFile(root + "cgroup")
	if err != nil {
		return Process{}, err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(root+"exe", &st); err != nil {
		return Process{}, err
	}
	repeat, err := procStart(root + "stat")
	repeatPID, pidErr := livePID(handle)
	if err != nil || pidErr != nil || repeatPID != pid || repeat != start {
		return Process{}, ErrUnverified
	}
	return Process{pid, start, string(cgroup), identity(st)}, nil
}

func procStart(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	at := bytes.LastIndex(data, []byte(") "))
	if at < 0 {
		return "", ErrUnverified
	}
	fields := strings.Fields(string(data[at+2:]))
	if len(fields) <= 19 {
		return "", ErrUnverified
	}
	if n, err := strconv.ParseUint(fields[19], 10, 64); err != nil || n == 0 {
		return "", ErrUnverified
	}
	return fields[19], nil
}

func isPIDFD(handle *os.File) bool {
	if handle == nil {
		return false
	}
	name, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", handle.Fd()))
	return err == nil && name == "anon_inode:[pidfd]"
}

func livePID(handle *os.File) (int, error) {
	if !isPIDFD(handle) {
		return 0, ErrUnverified
	}
	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", handle.Fd()))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(info), "\n") {
		if raw, ok := strings.CutPrefix(line, "Pid:"); ok {
			pid, err := strconv.Atoi(strings.TrimSpace(raw))
			exited, pollErr := pollExit(handle)
			if err == nil && pollErr == nil && pid > 1 && !exited {
				return pid, nil
			}
			break
		}
	}
	return 0, ErrUnverified
}

// Peer pins the creator of a role-created connected Unix endpoint. A
// manager-created listener is not an authenticated role endpoint.
func Peer(conn *net.UnixConn) (*os.File, *syscall.Ucred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	var creds *syscall.Ucred
	var peerFD int32 = -1
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		kind, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
		if err != nil || kind != syscall.SOCK_SEQPACKET {
			opErr = ErrUnverified
			return
		}
		creds, opErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if opErr != nil {
			return
		}
		const soPeerPidfd = 77
		size := uint32(4)
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, soPeerPidfd,
			uintptr(unsafe.Pointer(&peerFD)), uintptr(unsafe.Pointer(&size)), 0)
		if errno != 0 {
			opErr = errno
		} else if size != 4 || peerFD < 0 {
			opErr = ErrUnverified
		}
	}); err != nil {
		return nil, nil, err
	}
	if opErr != nil {
		if peerFD >= 0 {
			_ = syscall.Close(int(peerFD))
		}
		return nil, nil, opErr
	}
	handle := os.NewFile(uintptr(peerFD), "peer-pidfd")
	pid, err := livePID(handle)
	if err != nil || pid != int(creds.Pid) {
		handle.Close()
		return nil, nil, ErrUnverified
	}
	return handle, creds, nil
}

type ExpectedTransfer struct {
	Message                Transfer
	PeerUID, PeerGID       uint32
	Peer                   Process
	Process                Process
	Object                 Identity
	ProfileUID, ProfileGID uint32
}

// Receiver spends its challenge on the first attempted delivery, including
// malformed input. A retry requires a new challenge and a new trusted binding.
type Receiver struct {
	mu                       sync.Mutex
	spent                    bool
	expected                 ExpectedTransfer
	peerLaunch, targetLaunch *VerifiedLaunch
}

func NewReceiver(expected ExpectedTransfer) *Receiver {
	return &Receiver{expected: expected}
}

// NewLaunchReceiver requires the independently verified main-process receipt
// for each process used by this transfer. No proc-exe fallback is allowed.
func NewLaunchReceiver(e ExpectedTransfer, peer, target *VerifiedLaunch) (*Receiver, error) {
	if peer == nil || peer.run != e.Message.Run || peer.process != e.Peer ||
		(e.Message.Kind == ProcessHandle && (target == nil || target.run != e.Message.Run || target.process != e.Process)) {
		return nil, ErrUnverified
	}
	return &Receiver{expected: e, peerLaunch: peer, targetLaunch: target}, nil
}

func observeWithLaunch(f *os.File, proof *VerifiedLaunch) (Process, error) {
	if proof != nil {
		return proof.observe(f)
	}
	return ObserveProcess(f) // legacy C.2 fixture callers
}

func (r *Receiver) Receive(conn *net.UnixConn) (*os.File, error) {
	defer conn.Close() // Discard all queued rights, including a duplicate delivery.
	return r.receive(conn)
}

func (r *Receiver) receive(conn *net.UnixConn) (*os.File, error) {
	r.mu.Lock()
	if r.spent {
		r.mu.Unlock()
		return nil, ErrUnverified
	}
	r.spent = true
	r.mu.Unlock()
	e := r.expected
	if !e.Message.Run.valid() || e.Message.Version != 1 || !lease.ValidToken(e.Message.Challenge) ||
		e.PeerUID == 0 || e.PeerGID == 0 {
		return nil, ErrUnverified
	}
	peer, creds, err := Peer(conn)
	if err != nil {
		return nil, err
	}
	defer peer.Close()
	got, err := observeWithLaunch(peer, r.peerLaunch)
	if err != nil || got != e.Peer || creds.Uid != e.PeerUID || creds.Gid != e.PeerGID {
		return nil, ErrUnverified
	}
	var sender *syscall.Ucred
	if r.peerLaunch != nil {
		sender = creds
	}
	message, files, err := receiveFilesFrom(conn, 1, sender)
	if err != nil {
		return nil, err
	}
	f := files[0]
	want, err := json.Marshal(e.Message)
	if err != nil || !bytes.Equal(message, want) || r.validate(f) != nil {
		f.Close()
		return nil, ErrUnverified
	}
	got, err = observeWithLaunch(peer, r.peerLaunch)
	if err != nil || got != e.Peer {
		f.Close()
		return nil, ErrUnverified
	}
	return f, nil
}

func (r *Receiver) validate(f *os.File) error {
	if r.targetLaunch != nil && r.expected.Message.Kind == ProcessHandle {
		p, err := r.targetLaunch.observe(f)
		if err != nil || p != r.expected.Process {
			return ErrUnverified
		}
		return nil
	}
	return r.expected.validate(f)
}

func (e ExpectedTransfer) validate(f *os.File) error {
	if e.Message.Kind == ProcessHandle {
		p, err := ObserveProcess(f)
		if err != nil || p != e.Process {
			return ErrUnverified
		}
		return nil
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || identity(st) != e.Object {
		return ErrUnverified
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFL, 0)
	if errno != 0 {
		return errno
	}
	switch e.Message.Kind {
	case ProfileHandle:
		if st.Mode == syscall.S_IFDIR|0700 && st.Uid == e.ProfileUID && st.Gid == e.ProfileGID &&
			flags&(syscall.O_ACCMODE|oPath) == syscall.O_RDONLY {
			return nil
		}
	case PublisherHandle:
		link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
		if err == nil && strings.HasPrefix(link, "pipe:[") &&
			st.Mode&syscall.S_IFMT == syscall.S_IFIFO && flags&syscall.O_ACCMODE == syscall.O_WRONLY {
			return nil
		}
	}
	return ErrUnverified
}

func Send(conn *net.UnixConn, message Transfer, f *os.File) error {
	if message.Kind == PublisherHandle {
		return ErrUnverified
	}
	return sendDescriptor(conn, message, f)
}

// TransferPublisher consumes the caller's only writer, including on error.
// A failed send must not leave a publisher available for an old run.
func TransferPublisher(conn *net.UnixConn, message Transfer, writer *os.File) error {
	if writer == nil {
		return ErrUnverified
	}
	if message.Kind != PublisherHandle {
		_ = writer.Close()
		return ErrUnverified
	}
	return errors.Join(sendDescriptor(conn, message, writer), writer.Close())
}

func sendDescriptor(conn *net.UnixConn, message Transfer, f *os.File) error {
	if f == nil {
		return ErrUnverified
	}
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	rights := syscall.UnixRights(int(f.Fd()))
	n, oob, err := conn.WriteMsgUnix(data, rights, nil)
	if err == nil && (n != len(data) || oob != len(rights)) {
		return io.ErrShortWrite
	}
	return err
}

func receiveOne(conn *net.UnixConn) ([]byte, *os.File, error) {
	body, files, err := receiveFiles(conn, 1)
	if err != nil {
		return nil, nil, err
	}
	return body, files[0], nil
}

func receiveFiles(conn *net.UnixConn, count int) ([]byte, []*os.File, error) {
	return receiveFilesFrom(conn, count, nil)
}
func receiveFilesFrom(conn *net.UnixConn, count int, want *syscall.Ucred) ([]byte, []*os.File, error) {
	body := make([]byte, 1024)
	control := make([]byte, syscall.CmsgSpace(4*8)+syscall.CmsgSpace(syscall.SizeofUcred))
	n, size, flags, _, err := conn.ReadMsgUnix(body, control)
	messages, parseErr := syscall.ParseSocketControlMessage(control[:size])
	var fds []int
	unsupported := false
	seenCred := false
	wantMessages := 1
	if want != nil {
		wantMessages++
	}
	for _, message := range messages {
		if message.Header.Level == syscall.SOL_SOCKET && message.Header.Type == syscall.SCM_CREDENTIALS {
			creds, e := syscall.ParseUnixCredentials(&message)
			if seenCred || want == nil || e != nil || *creds != *want {
				unsupported = true
			}
			seenCred = true
			continue
		}
		rights, err := syscall.ParseUnixRights(&message)
		if err != nil {
			unsupported = true
			continue
		}
		fds = append(fds, rights...)
	}
	if err != nil || parseErr != nil || unsupported || len(fds) != count || len(messages) != wantMessages || (want != nil && !seenCred) ||
		flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || n == 0 {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
		return nil, nil, ErrUnverified
	}
	// Go's Linux ReadMsgUnix uses MSG_CMSG_CLOEXEC at recvmsg time.
	for _, fd := range fds {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		if errno != 0 || flags&syscall.FD_CLOEXEC == 0 {
			for _, f := range fds {
				_ = syscall.Close(f)
			}
			return nil, nil, ErrUnverified
		}
	}
	var files []*os.File
	for _, fd := range fds {
		files = append(files, os.NewFile(uintptr(fd), "inert-transfer"))
	}
	return body[:n], files, nil
}
