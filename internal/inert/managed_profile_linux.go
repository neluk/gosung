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
	"syscall"

	"gosung/internal/lease"
)

const profileRoot = "/var/lib/gosung-phase2b2c3/profile"

type profilePins struct {
	Parent, Worker, Custody Identity
}

func readProfilePins() (profilePins, error) {
	var p profilePins
	data, err := launchConfig("state", "profile.pin")
	if err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF ||
		p.Parent.Device != p.Worker.Device || p.Parent.Device != p.Custody.Device ||
		p.Parent.Inode == 0 || p.Worker.Inode == 0 || p.Custody.Inode == 0 ||
		p.Parent == p.Worker || p.Parent == p.Custody || p.Worker == p.Custody {
		return p, ErrUnverified
	}
	return p, nil
}

func readTransfer(conn *net.UnixConn, run Run, kind DescriptorKind) (Transfer, error) {
	var t Transfer
	var packet [1024]byte
	n, _, flags, _, err := conn.ReadMsgUnix(packet[:], nil)
	if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 ||
		json.Unmarshal(packet[:n], &t) != nil || t.Version != 1 || t.Run != run ||
		t.Kind != kind || !lease.ValidToken(t.Challenge) {
		return Transfer{}, ErrUnverified
	}
	want, _ := json.Marshal(t)
	if !bytes.Equal(packet[:n], want) {
		return Transfer{}, ErrUnverified
	}
	return t, nil
}

func writeJSON(conn *net.UnixConn, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	n, err := conn.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func (m *ManagedLaunch) sendProfile(channel *net.UnixConn, sup *VerifiedLaunch, c launchClaim) error {
	t, err := readTransfer(channel, c.Run, ProfileHandle)
	if err != nil {
		return err
	}
	p, err := readProfilePins()
	if err != nil {
		return err
	}
	parent, err := absoluteDir(profileRoot)
	if err != nil {
		return err
	}
	defer parent.Close()
	custody, err := openAt(parent, "custody", syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		return err
	}
	defer custody.Close()
	if id, err := fileIdentity(custody); err != nil || id != p.Custody {
		return ErrUnverified
	}
	profile, err := AcquireProfile(parent, custody, p.Parent, p.Worker, m.role.uid, m.role.gid, c.Run)
	if err != nil {
		return err
	}
	m.profile = profile
	f, err := profile.AttachVerified(c.Run, sup)
	if err != nil {
		return err
	}
	defer f.Close()
	return Send(channel, t, f)
}

func (m *ManagedLaunch) receiveProfile(s launchSession, c launchClaim) error {
	p, err := readProfilePins()
	if err != nil {
		return err
	}
	challenge := Transfer{1, c.Run, lease.NewToken(), ProfileHandle}
	role := gateRoles[1]
	r, err := NewLaunchReceiver(ExpectedTransfer{Message: challenge, PeerUID: role.uid, PeerGID: role.gid,
		Peer: s.peer.process, Object: p.Worker, ProfileUID: role.uid, ProfileGID: role.gid}, s.peer, nil)
	if err != nil {
		return err
	}
	if err := deadline(s.channel); err != nil {
		return err
	}
	if err := passCredentials(s.channel); err != nil {
		return err
	}
	if err := writeJSON(s.channel, challenge); err != nil {
		return err
	}
	m.escrow, err = r.QueueProfileEscrow(s.channel)
	if err != nil {
		return err
	}
	if err := m.inspectProfile(m.escrow, c.Supervisor, r.expected); err != nil {
		return fmt.Errorf("inspect queued profile: %w", err)
	}
	fmt.Fprintln(os.Stderr, "inert profile store metadata matched; local profile flock verified")
	return nil
}

type profileAck struct {
	Run        Run
	Supervisor string
	Worker     Identity
}

func readProfileAck(c launchClaim, worker Identity) error {
	data, err := launchConfig("state", "profile.ack")
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var a profileAck
	if d.Decode(&a) != nil || d.Decode(new(any)) != io.EOF ||
		a != (profileAck{c.Run, c.Supervisor, worker}) {
		return ErrUnverified
	}
	return nil
}

// CheckRestoredEscrow corroborates a restart's inherited OFD with its immutable
// installation pin and the operator's independently inspected store record.
// The restart takes no authorization and permits no reuse or deletion.
func (m *ManagedLaunch) CheckRestoredEscrow(f *os.File) error {
	if m.role != supervisorRole {
		return ErrUnverified
	}
	c, err := readLaunchClaim()
	if err != nil {
		return err
	}
	p, err := readProfilePins()
	if err != nil {
		return err
	}
	e := ExpectedTransfer{Message: Transfer{Kind: ProfileHandle}, Object: p.Worker,
		ProfileUID: gateRoles[1].uid, ProfileGID: gateRoles[1].gid}
	if err := errors.Join(e.validate(f), VerifyProfileLock(f), readProfileAck(c, p.Worker)); err != nil {
		return err
	}
	observed, err := lookupManager(managerEndpoint, m.handles.pid, true)
	if err != nil || observed.Unit != m.role.unit() || observed.MainPID != uint32(os.Getpid()) ||
		observed.Invocation == c.Supervisor {
		return ErrUnverified
	}
	if err := m.inspectProfile(f, observed.Invocation, e); err != nil {
		return err
	}
	m.recovery = true
	return nil
}

// FenceRecovery holds a restored descriptor even when its provenance cannot
// yet be resolved. It must never authorize another trial on this invocation.
func (m *ManagedLaunch) FenceRecovery() { m.recovery = true }
