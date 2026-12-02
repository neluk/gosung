package lifecycle

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"gosung/internal/clock"
)

const (
	serviceChildMode = "GOSUNG_SERVICE_TEST_CHILD_MODE"
	serviceChildPath = "GOSUNG_SERVICE_TEST_CHILD_PATH"
)

func crashServiceChild(t *testing.T, path, mode string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestServiceSubprocessHelper$", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), serviceChildMode+"="+mode, serviceChildPath+"="+path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		var output strings.Builder
		for scanner.Scan() {
			if scanner.Text() == "READY TO KILL" {
				line <- scanner.Text()
				return
			}
			output.WriteString(scanner.Text())
			output.WriteByte('\n')
		}
		line <- output.String()
	}()
	select {
	case got := <-line:
		if got != "READY TO KILL" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			waited = true
			t.Fatalf("child did not reach crash point: %q, stderr %q", got, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for subprocess crash point")
	}

	// Verify cross-process contention while the child still holds both locks.
	opened, err := openService(path, sqlitePolicy(t, "America/New_York"), serviceClock(), false)
	if opened != nil || !errors.Is(err, ErrServiceOwnership) {
		if opened != nil {
			_ = opened.Close()
		}
		t.Fatalf("parent opened active child's service database: %p, %v", opened, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("child did not exit by signal: %v, stderr %q", err, stderr.String())
	}
	status := exit.Sys().(syscall.WaitStatus)
	if !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("child exit = %v, stderr %q", status, stderr.String())
	}
}

func TestServiceCrashAfterFailedClockFaultCommit(t *testing.T) {
	path := servicePath(t)
	crashServiceChild(t, path, "fault-write")

	// The replacement observes a valid same-boot clock. The child never
	// committed a clock fault and its pending fault latch died with it.
	f := serviceClock()
	p := sqlitePolicy(t, "America/New_York")
	s := openTestService(t, path, f, false, ErrServiceLocked)
	assertSafety(t, s, safetyFaulted)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
	at := sqliteLocal(12, 0)
	day, err := p.CalendarDay(at)
	if err != nil {
		t.Fatal(err)
	}
	active := GrantID{Member: "active", Resource: sqliteResource, Day: day}
	issued := GrantID{Member: "unredeemed", Resource: sqliteResource, Day: day}
	assertServiceDenied(t, s, active)
	assertServiceDenied(t, s, issued)
	original := Status{Grant: GrantRedeemed, Session: SessionActive, RedeemedAt: at, Deadline: at.Add(30 * time.Minute)}
	assertForfeited(t, s.store, active, original)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE kind = 'forfeited' AND clock_terminal = 'service_safety'", 1)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyUnsafeRestart)
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	assertSafety(t, s, safetyRunning)
	assertForfeited(t, s.store, active, original)
	if s.Admit(active, active.Member, active.Resource) {
		t.Fatal("recovery restored an active reward from the dead process")
	}
	if _, err := s.IssueEligible(active.Member, "different resource"); !errors.Is(err, ErrDenied) {
		t.Fatalf("recovery reset daily consumption: %v", err)
	}
	serviceRedeem(t, s, issued)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyUnsafeRestart, safetyRecovered)
}

func TestServiceCrashAfterFailedStartupClockFaultCommit(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	active := serviceIssue(t, s, "active")
	original := serviceRedeem(t, s, active)
	if err := s.Shutdown(context.Background(), syntheticQuiesced); err != nil {
		t.Fatal(err)
	}
	crashServiceChild(t, path, "startup-fault-write")
	s = openTestService(t, path, f, false, ErrServiceLocked)
	assertSafety(t, s, safetyFaulted)
	assertServiceDenied(t, s, active)
	assertForfeited(t, s.store, active, original)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyShutdown, safetyStarting, safetyUnsafeRestart)
}

func TestServiceCrashDuringRecoveryCommit(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	active := serviceIssue(t, s, "active")
	original := serviceRedeem(t, s, active)
	issued := serviceIssue(t, s, "unredeemed")
	if err := s.Shutdown(context.Background(), nil); !errors.Is(err, ErrQuiescence) {
		t.Fatal(err)
	}
	assertSafety(t, s, safetyFaulted)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	crashServiceChild(t, path, "recover-commit")

	s = openTestService(t, path, f, false, ErrServiceLocked)
	assertSafety(t, s, safetyFaulted)
	assertServiceDenied(t, s, issued)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyQuiescenceFailed)
	assertForfeited(t, s.store, active, original)
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	assertSafety(t, s, safetyRunning)
	serviceRedeem(t, s, issued)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyQuiescenceFailed, safetyRecovered)
}

func TestServiceSubprocessHelper(t *testing.T) {
	mode := os.Getenv(serviceChildMode)
	if mode == "" {
		t.Skip("invoked as a child by a service crash test")
	}
	waitForKill := func() {
		fmt.Fprintln(os.Stdout, "READY TO KILL")
		_, _ = os.Stdin.Read(make([]byte, 1))
	}
	path, f := os.Getenv(serviceChildPath), serviceClock()
	switch mode {
	case "integrated-redemption":
		runIntegratedRedemptionChild(t, path, waitForKill)
	case "fault-write":
		s := readyService(t, path, f)
		active := serviceIssue(t, s, "active")
		serviceRedeem(t, s, active)
		serviceIssue(t, s, "unredeemed")
		serviceCommitHook(t, s, func() int { return 1 })
		f.advance(time.Minute, time.Minute+3*time.Second)
		if got, err := s.Status(active, active.Member, active.Resource); got != (Status{}) || !errors.Is(err, ErrStorage) {
			t.Fatalf("clock fault with failed commit = %+v, %v", got, err)
		}
		assertServiceDenied(t, s, active)
		assertSafety(t, s, safetyRunning)
		assertClockReason(t, s.store, faultDrift, true)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM grants WHERE session_state = 'active'", 1)
		assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized)
		waitForKill()
	case "startup-fault-write":
		rejectCommit := false
		source := testClockFunc(func() (clock.Observation, error) {
			rejectCommit = true
			return f.Observe()
		})
		s, err := prepareService(path, sqlitePolicy(t, "America/New_York"), source, false)
		if err != nil {
			t.Fatal(err)
		}
		assertSafety(t, s, safetyClean)
		t.Cleanup(func() { _ = s.Close() })
		serviceCommitHook(t, s, func() int {
			if rejectCommit {
				return 1
			}
			return 0 // Allow the reservation before clock sampling.
		})
		f.advance(time.Minute, time.Minute+3*time.Second)
		if err := s.start(); !errors.Is(err, ErrStorage) || s.State() != ServiceLocked {
			t.Fatalf("startup clock write failure = %s, %v", s.State(), err)
		}
		assertSafety(t, s, safetyRunning)
		assertClockReason(t, s.store, faultDrift, true)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM grants WHERE session_state = 'active'", 1)
		assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyShutdown, safetyStarting)
		waitForKill()
	case "recover-commit":
		recovering, sampled := false, false
		source := testClockFunc(func() (clock.Observation, error) {
			sampled = recovering
			return f.Observe()
		})
		s := openTestService(t, path, source, false, ErrServiceLocked)
		assertSafety(t, s, safetyFaulted)
		serviceCommitHook(t, s, func() int {
			if sampled {
				waitForKill()
				return 1
			}
			return 0 // The initial marker read also commits an immediate transaction.
		})
		recovering = true
		_ = s.Recover()
	default:
		switch {
		case strings.HasPrefix(mode, "evidence-"):
			runEvidenceCrashChild(t, path, mode, waitForKill)
		case strings.HasPrefix(mode, "interruption-"):
			runInterruptionCrashChild(t, path, mode, waitForKill)
		case strings.HasPrefix(mode, "boot-"):
			runBootCrashChild(t, path, mode, waitForKill)
		case strings.HasPrefix(mode, "storage-"):
			runStorageCrashChild(t, path, mode, waitForKill)
		default:
			t.Fatalf("unknown subprocess mode %q", mode)
		}
	}
	t.Fatal("subprocess continued past the requested crash point")
}
