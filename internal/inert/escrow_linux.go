//go:build linux && amd64

package inert

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// VerifyProfileLock inspects locks attached to the received open file
// description. Taking a new lock here could conceal loss of custody.
func VerifyProfileLock(file *os.File) error {
	if file == nil {
		return ErrUnverified
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", file.Fd()))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 9 && fields[0] == "lock:" && fields[2] == "FLOCK" &&
			fields[3] == "ADVISORY" && fields[4] == "WRITE" && fields[7] == "0" && fields[8] == "EOF" {
			return nil
		}
	}
	return ErrUnverified
}

// QueueProfileEscrow consumes the one-use receive challenge. Success means the
// supervisor holds the authenticated locked OFD and queued a copy to PID 1.
// Manager acknowledgment and independent store inspection must precede release
// by the original custodian. A send error leaves that custodian responsible.
func (r *Receiver) QueueProfileEscrow(role *net.UnixConn) (*os.File, error) {
	e := r.expected
	if os.Geteuid() != 271820107 || e.Message.Kind != ProfileHandle || e.PeerUID != 271820104 || e.PeerGID != 271820104 ||
		e.ProfileUID != 271820104 || e.ProfileGID != 271820104 {
		role.Close()
		return nil, ErrUnverified
	}
	f, err := r.Receive(role)
	if err != nil {
		return nil, err
	}
	if err := VerifyProfileLock(f); err != nil {
		f.Close()
		return nil, err
	}
	manager, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: "/run/systemd/notify", Net: "unixgram"})
	if err != nil {
		f.Close()
		return nil, err
	}
	defer manager.Close()
	if err := manager.SetWriteDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		f.Close()
		return nil, err
	}
	data := []byte("FDSTORE=1\nFDNAME=profile\nFDPOLL=0")
	rights := syscall.UnixRights(int(f.Fd()))
	n, m, err := manager.WriteMsgUnix(data, rights, nil)
	if err != nil || n != len(data) || m != len(rights) {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, io.ErrShortWrite
	}
	if err := profileBarrier(manager); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// The barrier orders processing of the preceding notification. Independent
// inspection of the store is still required to acknowledge its contents.
func profileBarrier(manager *net.UnixConn) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reader.Close()
	if err := reader.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		writer.Close()
		return err
	}
	data := []byte("BARRIER=1")
	rights := syscall.UnixRights(int(writer.Fd()))
	n, m, err := manager.WriteMsgUnix(data, rights, nil)
	closeErr := writer.Close()
	if err != nil || closeErr != nil || n != len(data) || m != len(rights) {
		return ErrUnverified
	}
	var b [1]byte
	if n, err := reader.Read(b[:]); n != 0 || err != io.EOF {
		return ErrUnverified
	}
	return nil
}
