//go:build linux && cgo

package selkies

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/watchdog"
)

type Config struct {
	Scope                         lease.Scope
	AdapterUID, WatchdogUID, GID  uint32
	SocketDir, Watchdog, Program  string
	RunID, ContainerID            string
	ContainerPID                  int
	LaunchFIFO, PasswordFile      string
	CertFile, KeyFile, ListenAddr string
}

func Run(ctx context.Context, c Config) (result error) {
	if os.Geteuid() != 0 || !c.Scope.Valid() || c.AdapterUID == 0 || c.WatchdogUID == 0 ||
		c.AdapterUID == c.WatchdogUID || c.AdapterUID == ^uint32(0) || c.WatchdogUID == ^uint32(0) {
		return errors.New("invalid Chrome supervisor configuration")
	}
	host, _, err := net.SplitHostPort(c.ListenAddr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("Chrome HTTPS listener must use 127.0.0.1")
	}
	var killAfter bool
	defer func() {
		if killAfter {
			result = errors.Join(result, Kill(c.RunID, c.ContainerID))
		}
	}()
	b, err := OpenBackend(c.RunID, c.ContainerID, c.ContainerPID)
	if err != nil {
		return err
	}
	defer b.Close()
	killAfter = true
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	notify, err := managerNotifier(ctx, c)
	if err != nil {
		return err
	}
	defer notify.Close()
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return err
	}
	value, err := os.ReadFile(c.PasswordFile)
	if err != nil {
		return err
	}
	password := strings.TrimSpace(string(value))
	raw, err := hex.DecodeString(password)
	if err != nil || len(raw) != 32 {
		return errors.New("expected a disposable 256-bit hex member credential")
	}
	listener, err := net.Listen("tcp4", c.ListenAddr)
	if err != nil {
		return err
	}
	front := &trackedListener{Listener: listener, live: make(map[*trackedConn]struct{})}
	defer front.Close()
	gate, err := watchdog.NewGate(watchdog.Config{Scope: c.Scope, WatchdogUID: c.WatchdogUID})
	if err != nil {
		return err
	}
	started := make(chan struct{})
	var startOnce sync.Once
	var startErr error
	var launched bool
	var readyMu sync.RWMutex
	ready := func() bool {
		readyMu.RLock()
		defer readyMu.RUnlock()
		return launched && gate.Allowed()
	}
	start := func() error {
		startOnce.Do(func() {
			if ctx.Err() != nil {
				startErr = ctx.Err()
				return
			}
			startErr = startWatchdog(ctx, c, gate)
			if startErr == nil {
				close(started)
			} else {
				cancel()
			}
		})
		return startErr
	}
	authority := listener.Addr().String()
	g := newGateway(c.Scope.Member, password, authority, b.Dial)
	g.allowed, g.begin = ready, start
	g.request = func(ctx context.Context, op ipc.Operation) bool { return adapter(ctx, c, op) }
	server := &http.Server{
		Handler: g, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 2 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		Protocols: new(http.Protocols),
	}
	server.Protocols.SetHTTP1(true)
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ServeTLS(front, "", "") }()
	var revokeOnce sync.Once
	revoke := func() {
		revokeOnce.Do(func() {
			log.Print("gate_denied=true")
			_ = front.Close()
		})
	}
	go func() {
		select {
		case <-gate.Done():
			revoke()
		case <-ctx.Done():
		}
	}()
	defer server.Close()
	if err := sendNotify(notify, "READY=1"); err != nil {
		return err
	}
	log.Printf("chrome_listening=https://%s resource=%s", authority, c.Scope.Resource)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-gate.Done():
			revoke()
			return nil
		case err := <-serveErr:
			if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-tick.C:
			if !b.Populated() {
				return errors.New("pinned workload disappeared")
			}
			if launched && !gate.Allowed() {
				revoke()
				return nil
			}
			select {
			case <-started:
				if !launched && gate.Allowed() {
					if err := release(c.LaunchFIFO); err != nil {
						return err
					}
					readyMu.Lock()
					launched = true
					readyMu.Unlock()
					log.Print("browser_launch=true")
				}
			default:
			}
			if err := sendNotify(notify, "WATCHDOG=1"); err != nil {
				return err
			}
		}
	}
}

func credential(uid, gid uint32) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid: uid, Gid: gid, Groups: []uint32{},
	}, Pdeathsig: syscall.SIGKILL}
}

func adapter(ctx context.Context, c Config, op ipc.Operation) bool {
	child := exec.CommandContext(ctx, c.Program, "adapter",
		"-op", string(op), "-socket-dir", c.SocketDir, "-member", c.Scope.Member,
		"-resource", c.Scope.Resource, "-day", c.Scope.Day)
	child.SysProcAttr = credential(c.AdapterUID, c.GID)
	child.Env = []string{}
	return child.Run() == nil
}

func startWatchdog(ctx context.Context, c Config, gate *watchdog.Gate) error {
	read, write, err := os.Pipe()
	if err != nil {
		return err
	}
	defer write.Close()
	child := exec.CommandContext(ctx, c.Watchdog, "-socket-dir", c.SocketDir, "-server-uid", "0",
		"-member", c.Scope.Member, "-resource", c.Scope.Resource, "-day", c.Scope.Day, "-enforcement-fd", "3")
	child.ExtraFiles = []*os.File{write}
	child.Stdout, child.Stderr = os.Stderr, os.Stderr
	child.SysProcAttr = credential(c.WatchdogUID, c.GID)
	child.Env = []string{}
	if err := child.Start(); err != nil {
		read.Close()
		return err
	}
	log.Printf("watchdog_pid=%d", child.Process.Pid)
	go func() { _ = child.Wait() }()
	go func() { _ = gate.Run(ctx, read) }()
	return nil
}

// Only the experiment's systemd unit may supply the independent process
// watchdog. Fail closed when it is unavailable or configured too loosely.
func managerNotifier(ctx context.Context, c Config) (*net.UnixConn, error) {
	name := os.Getenv("NOTIFY_SOCKET")
	period, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	pid := os.Getenv("WATCHDOG_PID")
	if err != nil || period < 250000 || period > 1000000 || name != "/run/systemd/notify" ||
		pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return nil, errors.New("systemd supervisor watchdog (250ms–1s) is required")
	}
	unit := (ChromeRun{ID: c.RunID}).SupervisorUnit()
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(membership) != "0::/system.slice/"+unit+"\n" {
		return nil, errors.New("supervisor must run in its dedicated systemd unit")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	query := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", unit,
		"-p", "MainPID", "-p", "NotifyAccess", "-p", "WatchdogSignal",
		"-p", "KillMode", "-p", "Restart", "-p", "ExecStopPost")
	query.Env = []string{}
	data, err := query.Output()
	if err != nil {
		return nil, fmt.Errorf("read supervisor systemd properties: %w", err)
	}
	props := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			props[key] = value
		}
	}
	expectedStop := "{ path=" + c.Program + " ; argv[]=" + c.Program +
		" kill -run-id " + c.RunID + " -container-id " + c.ContainerID + " ; "
	if props["MainPID"] != strconv.Itoa(os.Getpid()) || props["NotifyAccess"] != "main" ||
		props["WatchdogSignal"] != "9" || props["KillMode"] != "control-group" ||
		props["Restart"] != "no" || !strings.HasPrefix(props["ExecStopPost"], expectedStop) {
		return nil, errors.New("systemd unit lacks the required scoped crash cleanup")
	}
	return net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
}

func sendNotify(conn *net.UnixConn, event string) error {
	if err := conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		return err
	}
	n, err := conn.Write([]byte(event))
	if err != nil || n != len(event) {
		return fmt.Errorf("systemd watchdog notify failed: %d bytes, %v", n, err)
	}
	return nil
}
