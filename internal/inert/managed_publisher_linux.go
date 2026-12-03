//go:build linux && amd64

package inert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"gosung/internal/lease"
)

type publisherOffer struct {
	Transfer Transfer
	Pipe     Identity
}

func (m *ManagedLaunch) waitForPublisherClosure() error {
	if m.permit == nil {
		return ErrUnverified
	}
	expiry := time.Now().Add(time.Second)
	for {
		if m.permit.closed() {
			return nil
		}
		if time.Now().After(expiry) {
			return fmt.Errorf("%w: publisher exit and original pipe closure", ErrUnverified)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (m *ManagedLaunch) startPublisher(s launchSession, c launchClaim) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reader.Close()
	// TransferPublisher consumes writer, including on a failed send.
	defer func() {
		if writer != nil {
			writer.Close()
		}
	}()
	id, err := fileIdentity(reader)
	if err != nil {
		return err
	}
	witness, err := ObserveVerifiedPublisher(c.Run, s.peer.process, s.peer, reader, id)
	if err != nil {
		return err
	}
	m.permit = witness
	if err := deadline(s.conn); err != nil {
		return err
	}
	t := Transfer{1, c.Run, lease.NewToken(), PublisherHandle}
	if err := writeJSON(s.conn, publisherOffer{t, id}); err != nil {
		return err
	}
	var ready [2]byte
	if n, _, flags, _, err := s.conn.ReadMsgUnix(ready[:], nil); err != nil || n != 1 || ready[0] != 1 ||
		flags&(syscall.MSG_CTRUNC|syscall.MSG_TRUNC) != 0 {
		return ErrUnverified
	}
	err = TransferPublisher(s.conn, t, writer)
	writer = nil
	if err != nil {
		return err
	}
	if err := reader.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	var proof [1]byte
	if n, err := reader.Read(proof[:]); err != nil || n != 1 || proof[0] != 1 {
		return ErrUnverified
	}
	return m.heartbeat(s.conn, c.Run)
}

func (m *ManagedLaunch) heartbeat(conn *net.UnixConn, run Run) error {
	if err := conn.SetWriteDeadline(time.Now().Add(125 * time.Millisecond)); err != nil {
		return err
	}
	m.sequence++
	packet, _ := json.Marshal(Heartbeat{run, m.sequence})
	packet = append(packet, '\n')
	n, err := conn.Write(packet)
	if n != len(packet) {
		return errors.Join(io.ErrShortWrite, err)
	}
	return err
}

// The verified watchdog is the sole writer. It exits on loss of its authenticated
// input or immutable deadlines, and PID 1 then stops the bound workload role.
func (m *ManagedLaunch) publish(conn *net.UnixConn, sup *VerifiedLaunch, c launchClaim) error {
	if err := deadline(conn); err != nil {
		return err
	}
	var packet [1024]byte
	var offer publisherOffer
	n, _, flags, _, err := conn.ReadMsgUnix(packet[:], nil)
	if err != nil || flags&(syscall.MSG_CTRUNC|syscall.MSG_TRUNC) != 0 ||
		json.Unmarshal(packet[:n], &offer) != nil || offer.Transfer.Kind != PublisherHandle ||
		offer.Transfer.Run != c.Run || offer.Pipe.Inode == 0 {
		return ErrUnverified
	}
	want, _ := json.Marshal(offer)
	if !bytes.Equal(packet[:n], want) {
		return ErrUnverified
	}
	r, err := NewLaunchReceiver(ExpectedTransfer{Message: offer.Transfer, Object: offer.Pipe,
		Peer: sup.process, PeerUID: supervisorRole.uid, PeerGID: supervisorRole.gid}, sup, nil)
	if err != nil {
		return err
	}
	if err := passCredentials(conn); err != nil {
		return err
	}
	if n, err := conn.Write([]byte{1}); err != nil || n != 1 {
		return errors.Join(io.ErrShortWrite, err)
	}
	writer, err := r.receive(conn)
	if err != nil {
		return err
	}
	defer writer.Close()
	if n, err := writer.Write([]byte{1}); n != 1 || err != nil {
		return errors.Join(io.ErrShortWrite, err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	reason := watch(context.Background(), c.Run, c.Limits, conn)
	return fmt.Errorf("inert publisher fenced: %s", reason)
}
