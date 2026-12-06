//go:build linux && amd64

package inert

import (
	"errors"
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
	if err := queueProfileAndBarrier(manager, f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func queueProfileAndBarrier(manager *net.UnixConn, f *os.File) error {
	if err := manager.SetWriteDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		return err
	}
	if err := sendNotifyFD(manager, "FDSTORE=1\nFDNAME=profile\nFDPOLL=0", f); err != nil {
		return err
	}
	return profileBarrier(manager)
}

// net.UnixConn.WriteMsgUnix rejects connected SOCK_DGRAM sockets. Keep the
// fixed connected endpoint and use its poller/deadline for SCM_RIGHTS.
func sendNotifyFD(manager *net.UnixConn, message string, file *os.File) error {
	raw, err := manager.SyscallConn()
	if err != nil {
		return err
	}
	rights := syscall.UnixRights(int(file.Fd()))
	payload := []byte(message)
	var n int
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		for {
			n, sendErr = syscall.SendmsgN(int(fd), payload, rights, nil, syscall.MSG_NOSIGNAL|syscall.MSG_DONTWAIT)
			if sendErr != syscall.EINTR {
				return sendErr != syscall.EAGAIN
			}
		}
	})
	if err != nil {
		return err
	}
	if sendErr != nil {
		return sendErr
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	return nil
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
	sendErr := sendNotifyFD(manager, "BARRIER=1", writer)
	if err := errors.Join(sendErr, writer.Close()); err != nil {
		return err
	}
	var b [1]byte
	if n, err := reader.Read(b[:]); n != 0 || err != io.EOF {
		return ErrUnverified
	}
	return nil
}
