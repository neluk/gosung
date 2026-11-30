//go:build linux && cgo

package ipc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/policy"
	"gosung/internal/watchdog"
)

const syntheticLifetime = 650 * time.Millisecond
const syntheticRenewal = 150 * time.Millisecond
const processRole = "GOSUNG_LEASE_TEST_ROLE"

type leaseChild struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	output io.ReadCloser
	stderr bytes.Buffer
	waited bool
}

func spawnLeaseChild(t *testing.T, role, root, zone, day string, files ...*os.File) *leaseChild {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-test.run=^TestLeaseProcessHelper$", "-test.timeout=20s")
	cmd.Env = append(os.Environ(), processRole+"="+role,
		"GOSUNG_LEASE_TEST_ROOT="+root, "GOSUNG_LEASE_TEST_ZONE="+zone, "GOSUNG_LEASE_TEST_DAY="+day)
	cmd.ExtraFiles = files
	child := &leaseChild{cmd: cmd}
	if child.input, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if child.output, err = cmd.StdoutPipe(); err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = &child.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !child.waited {
			_ = child.cmd.Process.Kill()
			_ = child.cmd.Wait()
		}
		_ = child.input.Close()
	})
	return child
}

func (c *leaseChild) ready(t *testing.T) {
	t.Helper()
	result := make(chan string, 1)
	go func() {
		r := bufio.NewReader(c.output)
		line, _ := r.ReadString('\n')
		result <- line
	}()
	select {
	case line := <-result:
		if line != "ready\n" {
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
			c.waited = true
			t.Fatalf("child readiness = %q, stderr %q", line, &c.stderr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child readiness deadline")
	}
}

func (c *leaseChild) signal(t *testing.T, signal syscall.Signal) {
	t.Helper()
	if err := c.cmd.Process.Signal(signal); err != nil {
		t.Fatal(err)
	}
}

func (c *leaseChild) expectKilled(t *testing.T) {
	t.Helper()
	err := c.cmd.Wait()
	c.waited = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("expected SIGKILL, got %v, stderr %q", err, &c.stderr)
	}
}

func currentPolicyDay(t *testing.T) (zone, day string) {
	t.Helper()
	now := time.Now()
	for _, name := range []string{"UTC", "America/New_York", "Pacific/Honolulu", "Asia/Tokyo", "Asia/Dubai"} {
		location, err := time.LoadLocation(name)
		if err == nil {
			local := now.In(location)
			if local.Hour() >= 7 && local.Hour() <= 16 {
				return name, local.Format(time.DateOnly)
			}
		}
	}
	t.Fatal("could not select a policy zone safely before cutoff")
	return "", ""
}

func leaseProcessDirs(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("", "gosung-lease-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	for name, mode := range map[string]os.FileMode{"state": 0700, "run": 0750} {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestLeaseProcessContainment(t *testing.T) {
	uid := uint32(os.Geteuid())
	if uid == 0 {
		t.Skip("the isolated watchdog requires a non-root peer UID")
	}
	for _, fault := range []string{"controller killed", "controller unresponsive", "watchdog killed", "watchdog unresponsive", "session revoked"} {
		t.Run(fault, func(t *testing.T) {
			root := leaseProcessDirs(t)
			zone, day := currentPolicyDay(t)
			controller := spawnLeaseChild(t, "controller", root, zone, day)
			controller.ready(t)

			config := watchdog.Config{Scope: processScope(day), WatchdogUID: uid}
			gate, err := watchdog.NewGate(config)
			if err != nil {
				t.Fatal(err)
			}
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			finished := make(chan error, 1)
			go func() { finished <- gate.Run(ctx, read) }()
			if gate.Allowed() {
				t.Fatal("resource allowed startup without a verified lease")
			}

			worker := spawnLeaseChild(t, "watchdog", root, zone, day, write)
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			until := time.Now().Add(5 * time.Second)
			for !gate.Allowed() {
				select {
				case err := <-finished:
					t.Fatalf("gate closed before first lease: %v", err)
				case <-time.After(time.Millisecond):
				}
				if time.Now().After(until) {
					t.Fatal("watchdog did not deliver a lease")
				}
			}
			workload := spawnLeaseChild(t, "workload", root, zone, day)
			workload.ready(t)
			terminated := make(chan time.Time, 1)
			go func() {
				<-gate.Done()
				_ = workload.cmd.Process.Kill()
				terminated <- time.Now()
			}()

			failedAt := time.Now()
			switch fault {
			case "controller killed":
				controller.signal(t, syscall.SIGKILL)
			case "controller unresponsive":
				controller.signal(t, syscall.SIGSTOP)
			case "watchdog killed":
				worker.signal(t, syscall.SIGKILL)
			case "watchdog unresponsive":
				worker.signal(t, syscall.SIGSTOP)
			case "session revoked":
				if _, err := io.WriteString(controller.input, "revoke\n"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case ended := <-terminated:
				delay := ended.Sub(failedAt)
				t.Logf("fault to synthetic termination signal %s (configured lease %s, renewal %s)", delay, syntheticLifetime, syntheticRenewal)
				if delay > syntheticLifetime+750*time.Millisecond {
					t.Fatalf("synthetic termination was late: %s", delay)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("resource failed to revoke independently")
			}
			workload.expectKilled(t)
			t.Logf("fault to confirmed subprocess termination %s", time.Since(failedAt))
			if gate.Allowed() {
				t.Fatal("resource still allows access after observed failure")
			}
			if fault == "controller killed" {
				controller.expectKilled(t)
			}
			if fault == "watchdog killed" {
				worker.expectKilled(t)
			}
		})
	}
}

func processScope(day string) lease.Scope {
	return lease.Scope{Member: "synthetic-member", Resource: "synthetic-desk", Day: day}
}

func TestLeaseProcessHelper(t *testing.T) {
	role := os.Getenv(processRole)
	if role == "" {
		t.Skip("invoked only by the isolated lease process tests")
	}
	root, zone, day := os.Getenv("GOSUNG_LEASE_TEST_ROOT"), os.Getenv("GOSUNG_LEASE_TEST_ZONE"), os.Getenv("GOSUNG_LEASE_TEST_DAY")
	dir := filepath.Join(root, "run")
	uid := uint32(os.Geteuid())
	scope := processScope(day)
	switch role {
	case "workload":
		fmt.Fprintln(os.Stdout, "ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "watchdog":
		file := os.NewFile(3, "synthetic-enforcement")
		sink, err := watchdog.NewPipe(file)
		if err != nil {
			t.Fatal(err)
		}
		err = watchdog.Run(context.Background(), watchdog.Config{Scope: scope, WatchdogUID: uid},
			WatchdogClient{Directory: dir, ServerUID: uid}, sink)
		if !errors.Is(err, lease.ErrExpired) && !errors.Is(err, lease.ErrDenied) && !errors.Is(err, syscall.EPIPE) {
			t.Fatalf("watchdog ended: %v", err)
		}
	case "controller":
		p, err := policy.ParseYAML([]byte(fmt.Sprintf("timezone: %s\nreward_minutes: 30\ndaily_cutoff: '19:00'\n", zone)))
		if err != nil {
			t.Fatal(err)
		}
		service, err := lifecycle.CreateService(filepath.Join(root, "state", "gosung.sqlite"), p)
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()
		if err := service.InitializeBy(0); err != nil {
			t.Fatal(err)
		}
		adapter := nextUID(uid)
		if err := service.EnrollResource(lifecycle.Resource{ID: scope.Resource, AdapterUID: adapter, WatchdogUID: uid}, 0); err != nil {
			t.Fatal(err)
		}
		id, err := service.IssueSimulated(scope.Member, scope.Resource, 0)
		if err != nil || toGrant(id).Day != day {
			t.Fatalf("synthetic issue: %+v, %v", id, err)
		}
		if status, err := service.AdapterSession(adapter, id, lifecycle.AdapterRedeem); err != nil || status.Session != lifecycle.SessionActive {
			t.Fatalf("synthetic redemption: %+v, %v", status, err)
		}
		gid := uint32(os.Getegid())
		server, err := listenConfigured(service, dir, gid, peerRoles{daemon: ^uint32(0)}, requestTimeout,
			lease.Timing{Duration: syntheticLifetime, Renewal: syntheticRenewal})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(os.Stdout, "ready")
		input := bufio.NewScanner(os.Stdin)
		for input.Scan() {
			if input.Text() != "revoke" {
				t.Fatalf("unknown synthetic command %s", strconv.Quote(input.Text()))
			}
			if _, err := service.RevokeBy(id, 0); err != nil {
				t.Fatal(err)
			}
		}
		_ = server.Shutdown(context.Background())
	default:
		t.Fatalf("unknown helper role %q", role)
	}
}
