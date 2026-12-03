//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"gosung/internal/inert"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(126)
	}
}

func run() error {
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); e != 0 {
		return e
	}
	if os.Geteuid() == 271820108 {
		if len(os.Args) != 2 {
			return inert.ErrUnverified
		}
		if _, err := inert.RuntimeStatus(271820108, 271820108); err != nil {
			return err
		}
		switch os.Args[1] {
		case "kill-chrome", "kill-watchdog":
			return inert.RunFixedActuator(os.Args[1][5:], os.Stdin, os.Stdout)
		default:
			return inert.ErrUnverified
		}
	}
	if len(os.Args) != 1 {
		return errors.New("inert role accepts no arguments")
	}
	uid := uint32(os.Geteuid())
	var gid uint32
	var role string
	switch uid {
	case 271820107:
		role, gid = "supervisor", 271820106
	case 271820103:
		role, gid = "watchdog", 271820105
	case 271820104:
		role, gid = "chrome", 271820104
	default:
		return inert.ErrUnverified
	}
	status, err := inert.RuntimeStatus(uid, gid)
	if err != nil {
		return err
	}
	fmt.Print(status)
	slot := os.Getenv("INERT_SLOT")
	if slot == "" && role == "supervisor" {
		return nil
	} // C.2 credential probe
	init, err := os.ReadFile("/proc/1/comm")
	if err != nil || string(init) != "systemd\n" {
		return inert.ErrUnverified
	}
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(membership) != "0::/system.slice/system-gosung2b2c1.slice/gosung2b2c1-"+role+".service\n" {
		return inert.ErrUnverified
	}
	launch, err := inert.OpenManagedLaunch()
	if err != nil {
		return err
	}
	defer launch.Close()
	if role == "supervisor" {
		if slot == "profile" {
			syscall.CloseOnExec(3)
			// PID 1 retains the OFD. Recovery requires predecessor and run
			// evidence before this process can use or release its duplicate.
			profile := os.NewFile(3, "profile")
			defer profile.Close()
			if err := launch.CheckRestoredEscrow(profile); err != nil {
				launch.FenceRecovery()
				fmt.Fprintln(os.Stderr, "inert restored profile unresolved; custody retained")
			} else {
				fmt.Fprintln(os.Stderr, "inert restored profile verified; recovery fenced")
			}
			return fencedSupervisor(launch)
		}
		if slot != "none" {
			return inert.ErrUnverified
		}
		return fencedSupervisor(launch)
	}
	if slot != "listener" {
		return inert.ErrUnverified
	}
	syscall.CloseOnExec(3)
	f := os.NewFile(3, "role-listener")
	listener, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	defer listener.Close()
	l, ok := listener.(*net.UnixListener)
	if !ok {
		return inert.ErrUnverified
	}
	conn, err := l.AcceptUnix()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := launch.Gate(conn); err != nil {
		return err
	}
	// The admission layer is fenced. Keep the stable main identity alive
	// until the controlling supervisor disconnects or PID 1 stops the unit.
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	var unexpected [1]byte
	_, err = conn.Read(unexpected[:])
	if err == io.EOF {
		return nil
	}
	return inert.ErrUnverified
}

// Readiness describes only a closed control plane. No recovery, reservation,
// activation or authorization occurs on entry or on manager restart.
func fencedSupervisor(launch *inert.ManagedLaunch) error {
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: "/run/systemd/notify", Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	notify := func(event string) error {
		if err := conn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			return err
		}
		_, err := conn.Write([]byte(event))
		return err
	}
	if err := notify("READY=1\nWATCHDOG=1\nSTATUS=Inert admission fenced"); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- monitorTrial(ctx, launch) }()
	defer func() {
		cancel()
		if result != nil {
			<-result
		}
	}()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-result:
			result = nil
			return err
		case <-ticker.C:
			if err := notify("WATCHDOG=1"); err != nil {
				return err
			}
		}
	}
}

func monitorTrial(ctx context.Context, launch *inert.ManagedLaunch) error {
	ticker := time.NewTicker(125 * time.Millisecond)
	defer ticker.Stop()
	settled := false
	for {
		if !settled {
			err := launch.ProbeCurrent()
			switch {
			case err == nil:
				settled = true
				fmt.Fprintln(os.Stderr, "inert reciprocal receipts and handoffs verified")
			case errors.Is(err, inert.ErrStaleLaunchClaim):
				settled = true
				fmt.Fprintln(os.Stderr, "inert predecessor reservation retained; recovery fenced")
			case errors.Is(err, inert.ErrNoLaunchClaim):
			default:
				return err
			}
		} else if err := launch.ObserveCurrent(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
