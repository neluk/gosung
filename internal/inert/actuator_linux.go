//go:build linux && amd64

package inert

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// A root-owned stop claim fences one role of one launch reservation and
// records the exact manager-owned objects observed before the stop.
type stopClaim struct {
	Run               Run
	Invocation        string
	Slice, Leaf, Kill Identity
}

func readStopClaim(r launchRole, c launchClaim) (stopClaim, error) {
	var stop stopClaim
	data, err := launchConfig("state", "stop-"+r.name)
	if err != nil {
		return stop, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&stop) != nil || d.Decode(new(any)) != io.EOF || !stop.matches(c, r) {
		return stop, ErrUnverified
	}
	return stop, nil
}

func (s stopClaim) matches(c launchClaim, r launchRole) bool {
	return s.Run == c.Run && s.Run.valid() && (r == gateRoles[0] || r == gateRoles[1]) &&
		s.Invocation == c.invocation(r) &&
		s.Slice.Device == s.Leaf.Device && s.Leaf.Device == s.Kill.Device &&
		s.Slice.Inode != 0 && s.Leaf.Inode != 0 && s.Kill.Inode != 0 &&
		s.Slice != s.Leaf && s.Leaf != s.Kill && s.Slice != s.Kill
}

func stopScope(r launchRole, s stopClaim) (*Cgroup, error) {
	return OpenManagerCgroup(s.Slice, s.Leaf, s.Run, r == gateRoles[0])
}

func validateStopRequest(data []byte, stop stopClaim, launch launchClaim, target launchRole) error {
	want, _ := json.Marshal(stop)
	if !stop.matches(launch, target) || !bytes.Equal(data, want) {
		return ErrUnverified
	}
	return nil
}

// RunFixedActuator receives a single generation-bound packet. PID 1 gives
// each fixed template only its literal cgroup.kill descriptor on stdout.
// The oneshot job is ordered Before= the target, so PID 1 cannot start a
// successor while this writer is running. The original pidfd is mandatory.
func RunFixedActuator(role string, socket, output *os.File) error {
	var target launchRole
	for _, r := range gateRoles {
		if role == r.name {
			target = r
		}
	}
	if target.name == "" {
		return ErrUnverified
	}
	label, err := os.ReadFile("/proc/self/attr/current")
	if err != nil || !bytes.Equal(bytes.TrimSpace(label), []byte("gosung2b2c3-kill-"+role+" (enforce)")) {
		return ErrUnverified
	}
	if err := lockInertImage(); err != nil {
		return err
	}
	conn, err := toUnix(socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := readLaunchClaim()
	if err != nil {
		return err
	}
	stop, err := readStopClaim(target, c)
	if err != nil {
		return err
	}
	pin, err := imageManifest()
	if err != nil {
		return err
	}
	sup := nativeVerifier(supervisorRole, c, pin)
	peer, before, err := sup.peer(conn)
	if err != nil {
		return err
	}
	defer peer.Close()
	creds := syscall.Ucred{Pid: int32(before.PID), Uid: supervisorRole.uid, Gid: supervisorRole.gid}
	// The client sends only after this challenge marker. SO_PASSCRED is on
	// before the sender queues its packet.
	if err := passCredentials(conn); err != nil {
		return err
	}
	if n, err := conn.Write([]byte{1}); err != nil || n != 1 {
		return errors.Join(io.ErrShortWrite, err)
	}
	data, files, err := receiveFilesFrom(conn, 1, &creds)
	if err != nil {
		return err
	}
	handle := files[0]
	defer handle.Close()
	if err := validateStopRequest(data, stop, c, target); err != nil {
		return err
	}
	scope, err := stopScope(target, stop)
	if err != nil {
		return err
	}
	defer scope.Close()
	current, err := scope.control("cgroup.kill", oPath)
	if err != nil {
		return err
	}
	defer current.Close()
	if err := checkKillOutput(output, current, stop.Kill); err != nil {
		return err
	}
	v := nativeVerifier(target, c, pin)
	if _, err := v.check(handle); err != nil {
		return err
	}
	if p, err := sup.check(peer); err != nil || p != before {
		return ErrUnverified
	}
	// Recheck the handoff after the independent manager lookups, as close
	// to the write as possible. A removed cgroup stays dead on this fd.
	if err := confirmClaim(c); err != nil {
		return err
	}
	if again, err := readStopClaim(target, c); err != nil || again != stop {
		return ErrUnverified
	}
	if _, err := livePID(handle); err != nil {
		return err
	}
	n, err := output.WriteString("1")
	if err != nil || n != 1 {
		return errors.Join(io.ErrShortWrite, err)
	}
	_, err = conn.Write([]byte("written"))
	return err
}

func checkKillOutput(output, current *os.File, want Identity) error {
	if verifyCgroup(output, want) != nil || verifyCgroup(current, want) != nil {
		return ErrUnverified
	}
	var st syscall.Stat_t
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, output.Fd(), syscall.F_GETFL, 0)
	if errno != 0 || flags&(oPath|syscall.O_ACCMODE) != syscall.O_WRONLY ||
		syscall.Fstat(int(output.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 {
		return ErrUnverified
	}
	return nil
}

func passCredentials(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1)
	})
	return errors.Join(err, optErr)
}

func (m *ManagedLaunch) requestStop(c launchClaim, r launchRole, session launchSession, stop stopClaim) error {
	if !stop.matches(c, r) || session.peer.current() != nil {
		return ErrUnverified
	}
	conn, err := net.DialTimeout("unixpacket", "/run/gosung-phase2b2c3/gosung2b2c1-kill-"+r.name+".sock", 500*time.Millisecond)
	if err != nil {
		return err
	}
	defer conn.Close()
	raw := conn.(*net.UnixConn)
	if err := deadline(raw); err != nil {
		return err
	}
	var ack [8]byte
	n, _, flags, _, err := raw.ReadMsgUnix(ack[:], nil)
	if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || n != 1 || ack[0] != 1 {
		return ErrUnverified
	}
	data, _ := json.Marshal(stop)
	rights := syscall.UnixRights(int(session.peer.objects.pid.Fd()))
	n, oob, err := raw.WriteMsgUnix(data, rights, nil)
	if err != nil || n != len(data) || oob != len(rights) {
		return errors.Join(io.ErrShortWrite, err)
	}
	n, _, flags, _, err = raw.ReadMsgUnix(ack[:], nil)
	if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || string(ack[:n]) != "written" {
		return ErrUnverified
	}
	return nil
}
