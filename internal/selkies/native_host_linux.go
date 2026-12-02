//go:build linux && amd64 && cgo

package selkies

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gosung/internal/clock"
	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/unixwire"
)

const (
	nativeUnit = "gosung-chrome-supervisor.service"
	unitGroup  = "/system.slice/" + nativeUnit
)

type NativeConfig struct {
	Resource                         lifecycle.Resource
	Member                           string
	Inventory, RuntimeDir, Profile   string
	GosungDir, Watchdog, Program     string
	GosungUID, ControlGID, AccessGID uint32
	WorkloadUID, WorkloadGID         uint32
	Provision                        bool
}

func (c NativeConfig) validate() error {
	if os.Geteuid() != 0 || !lifecycle.ValidResourceID(c.Resource.ID) || !lease.ValidMember(c.Member) ||
		!c.distinctUIDs() || c.ControlGID == 0 || c.AccessGID == 0 || c.WorkloadGID == 0 ||
		c.WorkloadGID == c.AccessGID || c.WorkloadGID == c.ControlGID ||
		c.ControlGID == ^uint32(0) || c.AccessGID == ^uint32(0) || c.WorkloadGID == ^uint32(0) {
		return errors.New("Chrome supervisor requires distinct service, adapter, watchdog and workload identities")
	}
	for _, path := range []string{c.Inventory, c.RuntimeDir, c.Profile, c.GosungDir, c.Watchdog, c.Program} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsAny(path, " \t\n") {
			return errors.New("Chrome supervisor requires canonical absolute paths")
		}
	}
	for _, path := range []string{c.Watchdog, c.Program} {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		info, err := os.Stat(real)
		if err != nil {
			return err
		}
		uid, _ := unixwire.UIDGID(info)
		if uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
			!protectedAncestors(real) || !protectedAncestors(path) || real != path {
			return errors.New("Chrome supervisor and watchdog executables require root-controlled paths")
		}
	}
	return nil
}

func verifySupervisorCapabilities() error {
	// CHOWN, DAC_OVERRIDE, KILL, SETGID and SETUID. In particular, the
	// unit has no SYS_ADMIN, NET_ADMIN, SYS_PTRACE or Docker API access.
	const required uint64 = 1<<0 | 1<<1 | 1<<5 | 1<<6 | 1<<7
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	seen := 0
	for _, line := range strings.Split(string(status), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name != "CapEff" && name != "CapBnd" {
			continue
		}
		bits, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		if err != nil || bits != required {
			return errors.New("supervisor requires the bounded CHOWN, DAC_OVERRIDE, KILL, SETGID and SETUID capability set")
		}
		seen++
	}
	if seen != 2 {
		return errors.New("supervisor capability bounds cannot be established")
	}
	return nil
}

func (c NativeConfig) distinctUIDs() bool {
	seen := map[uint32]bool{0: true, ^uint32(0): true}
	for _, uid := range []uint32{c.GosungUID, c.WorkloadUID, c.Resource.AdapterUID, c.Resource.WatchdogUID} {
		if seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

func protectedAncestors(path string) bool {
	for path = filepath.Dir(path); ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return false
		}
		uid, _ := unixwire.UIDGID(info)
		if uid != 0 {
			return false
		}
		if path == "/" {
			return true
		}
	}
}

func lockNativeDirectory(path string, uid, gid uint32, mode os.FileMode) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err == nil {
		owner, group := unixwire.UIDGID(info)
		if owner != uid || group != gid || info.Mode().Perm() != mode {
			err = fmt.Errorf("unexpected identity or access mode on %s", path)
		}
	}
	if err == nil {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func RunNativeSupervisor(ctx context.Context, c NativeConfig) error {
	if err := c.validate(); err != nil {
		return err
	}
	if err := verifySupervisorCapabilities(); err != nil {
		return err
	}
	for _, path := range []string{c.Inventory, c.RuntimeDir, c.Profile} {
		if !protectedAncestors(path) {
			return fmt.Errorf("unprotected Chrome supervisor ancestry: %s", path)
		}
	}
	profileParent, err := os.Lstat(filepath.Dir(c.Profile))
	if err != nil {
		return err
	}
	_, gid := unixwire.UIDGID(profileParent)
	if gid != c.WorkloadGID || profileParent.Mode().Perm() != 0710 {
		return errors.New("profile parent must be root-owned and searchable only by the workload group")
	}
	profile, err := lockNativeDirectory(c.Profile, c.WorkloadUID, c.WorkloadGID, 0700)
	if err != nil {
		return err
	}
	defer profile.Close()
	state, err := lockNativeDirectory(filepath.Dir(c.Inventory), 0, 0, 0700)
	if err != nil {
		return err
	}
	defer state.Close()
	runtime, err := lockNativeDirectory(c.RuntimeDir, 0, c.ControlGID, 0750)
	if err != nil {
		return err
	}
	defer runtime.Close()
	manager, period, err := nativeManager(ctx, c)
	if err != nil {
		return err
	}
	defer manager.Close()
	root, err := os.Open("/sys/fs/cgroup" + unitGroup)
	if err != nil {
		return err
	}
	defer root.Close()
	boot, err := (clock.Native{}).BootID()
	if err != nil || !clock.ValidBootID(boot) {
		return errors.Join(errors.New("could not establish host boot"), err)
	}
	s := &nativeSupervisor{
		cfg: c, boot: boot, provision: c.Provision,
		kernel: nativeKernel{root: root, program: c.Program, profile: c.Profile, uid: c.WorkloadUID, gid: c.WorkloadGID},
	}
	s.publish = s.watch
	startup, cancel := context.WithTimeout(ctx, 3*time.Second)
	err = s.startup(startup)
	cancel()
	if err != nil {
		return err
	}
	listener, err := ipc.ListenSupervisorSocket(c.RuntimeDir, supervisorSocket, c.ControlGID)
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel = context.WithCancel(ctx)
	defer cancel()
	if err := sendNotify(manager, "READY=1\nWATCHDOG=1"); err != nil {
		return err
	}
	finished := make(chan error, 1)
	go func() { finished <- s.serve(ctx, listener) }()
	tick := time.NewTicker(period / 4)
	defer tick.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			cancel()
			err = <-finished
			break loop
		case err = <-finished:
			break loop
		case now := <-tick.C:
			if deadline := s.progressDeadline.Load(); deadline != nil && !now.Before(*deadline) {
				continue
			}
			if err = sendNotify(manager, "WATCHDOG=1"); err != nil {
				_ = listener.Close()
				cancel()
				err = errors.Join(err, <-finished)
				break loop
			}
		}
	}
	// On service shutdown systemd also kills the complete delegated subtree.
	// Pending native verification can prove only after observing it empty.
	cleanup, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	s.control.Lock()
	defer s.control.Unlock()
	return errors.Join(err, s.stopActive(cleanup))
}

func nativeManager(ctx context.Context, c NativeConfig) (*net.UnixConn, time.Duration, error) {
	init, err := os.ReadFile("/proc/1/comm")
	if err != nil || string(init) != "systemd\n" {
		return nil, 0, errors.New("host systemd must own the Chrome supervisor")
	}
	if err := verifyFullCgroupMount(); err != nil {
		return nil, 0, err
	}
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(membership) != "0::"+unitGroup+"\n" {
		return nil, 0, errors.New("the Chrome supervisor must run in its dedicated systemd unit")
	}
	name := os.Getenv("NOTIFY_SOCKET")
	micros, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	pid := os.Getenv("WATCHDOG_PID")
	if err != nil || micros < 250000 || micros > 1000000 || name != "/run/systemd/notify" ||
		pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return nil, 0, errors.New("systemd independent watchdog must be between 250ms and 1s")
	}
	properties := map[string]string{
		"MainPID": strconv.Itoa(os.Getpid()), "NotifyAccess": "main", "WatchdogSignal": "9",
		"KillMode": "control-group", "SendSIGKILL": "yes", "FinalKillSignal": "9",
		"KillSignal": "9", "PrivateNetwork": "yes", "Delegate": "yes",
		"ControlGroup": unitGroup, "Restart": "on-failure", "Type": "notify",
		"PrivateTmp": "yes", "PrivateDevices": "yes", "ProtectHome": "yes", "ProtectSystem": "strict",
		"NoNewPrivileges": "yes",
		"ReadWritePaths":  strings.Join([]string{c.RuntimeDir, filepath.Dir(c.Inventory), c.Profile}, " "),
	}
	args := []string{"show", nativeUnit}
	for key := range properties {
		args = append(args, "-p", key)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	query := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	query.Env = []string{}
	out, err := query.Output()
	if err != nil {
		return nil, 0, fmt.Errorf("inspect independent supervisor properties: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && properties[key] == value {
			delete(properties, key)
		}
	}
	if len(properties) != 0 {
		return nil, 0, fmt.Errorf("systemd supervisor properties did not match: %v", properties)
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	return conn, time.Duration(micros) * time.Microsecond, err
}
