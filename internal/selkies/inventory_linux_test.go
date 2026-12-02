//go:build linux && cgo

package selkies

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"gosung/internal/lease"
	"gosung/internal/lifecycle"
)

const (
	testBoot = "22222222-2222-4222-8222-222222222222"
	nextBoot = "33333333-3333-4333-8333-333333333333"
)

var testContainer = strings.Repeat("a", 64)

func fixtureBinding() lifecycle.WorkloadBinding {
	return lifecycle.WorkloadBinding{
		InterruptedService: lifecycle.InterruptedService{
			Installation: lease.NewToken(), Epoch: lease.NewToken(), BootID: testBoot, SafetyEvent: 2,
			Resource: lifecycle.Resource{ID: "chrome", AdapterUID: 61001, WatchdogUID: 61002},
		},
		Scope:   lease.Scope{Member: "fixture", Resource: "chrome", Day: "2026-12-02"},
		Session: lease.NewToken(), LeaseGeneration: lease.NewToken(),
	}
}

func nextBinding(b lifecycle.WorkloadBinding) lifecycle.WorkloadBinding {
	b.SafetyEvent += 2
	b.Epoch, b.Session, b.LeaseGeneration = lease.NewToken(), lease.NewToken(), lease.NewToken()
	return b
}

func provisionFixture(t *testing.T) (*RunInventory, ChromeRun) {
	t.Helper()
	return provisionFixtureWithBinding(t, fixtureBinding())
}

func provisionFixtureWithBinding(t *testing.T, binding lifecycle.WorkloadBinding) (*RunInventory, ChromeRun) {
	t.Helper()
	path := filepath.Join(protectedFixtureDir(t), "inventory")
	inventory, run, err := ProvisionRunInventory(path, binding)
	if err != nil {
		t.Fatal(err)
	}
	return inventory, run
}

func protectedFixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func readFixtureRun(t *testing.T, inventory *RunInventory) runRecord {
	t.Helper()
	var record runRecord
	err := inventory.withRecord(func(_ *os.File, r runRecord) error {
		record = r
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestChromeRunInventoryPublication(t *testing.T) {
	inventory, run := provisionFixture(t)
	if record := readFixtureRun(t, inventory); record.Launch != launchReserved || record.Run != run {
		t.Fatalf("reservation = %+v", record)
	}
	for name, mode := range map[string]os.FileMode{inventory.path: 0700, filepath.Join(inventory.path, inventoryName): 0600} {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("private path %s mode = %v, %v", name, info, err)
		}
	}
	second, err := OpenRunInventory(inventory.path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := second.Reserve(run.Binding)
	if err != nil || got != run {
		t.Fatalf("repeat reservation = %+v, %v", got, err)
	}
	if _, _, err := ProvisionRunInventory(inventory.path, run.Binding); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing inventory reprovision = %v", err)
	}

	err = inventory.CreateWorkload(t.Context(), run.ID, func(_ context.Context, reserved ChromeRun) (string, error) {
		// A different process could read this complete receipt upon acquiring
		// the lock after a crash. The callback cannot precede publication.
		data, err := os.ReadFile(filepath.Join(inventory.path, inventoryName))
		var record runRecord
		if err != nil || json.Unmarshal(data, &record) != nil || record.Launch != launchCreating ||
			record.Run != run || reserved != run {
			t.Fatalf("creation opened without durable intent: %+v, %v", record, err)
		}
		return testContainer, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	record := readFixtureRun(t, inventory)
	if record.Launch != launchCreated || record.Run.ContainerID != testContainer {
		t.Fatalf("creation confirmation = %+v", record)
	}
	if _, err := second.Reserve(nextBinding(run.Binding)); err == nil {
		t.Fatal("unsettled run replaced")
	}
}

func TestChromeRunInventoryRejectsUntrustedState(t *testing.T) {
	for _, name := range []string{"missing directory", "missing record", "truncated", "inconsistent",
		"unknown field", "wrong permissions", "writable parent", "symlink", "hardlink"} {
		t.Run(name, func(t *testing.T) {
			inventory, run := provisionFixture(t)
			path := filepath.Join(inventory.path, inventoryName)
			var err error
			switch name {
			case "missing directory":
				err = os.RemoveAll(inventory.path)
			case "missing record":
				err = os.Remove(path)
			case "truncated":
				err = os.WriteFile(path, []byte("{"), 0600)
			case "inconsistent":
				bad := readFixtureRun(t, inventory)
				bad.Launch = launchCreated // No immutable container ID.
				data, _ := json.Marshal(bad)
				err = os.WriteFile(path, data, 0600)
			case "unknown field":
				data, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Fatal(readErr)
				}
				unsafe := append(append([]byte{}, data[:len(data)-1]...), []byte(`,"asserted_quiescent":true}`)...)
				err = os.WriteFile(path, unsafe, 0600)
			case "wrong permissions":
				err = os.Chmod(path, 0644)
			case "writable parent":
				err = os.Chmod(filepath.Dir(inventory.path), 0770)
			case "symlink":
				other := filepath.Join(inventory.path, "other")
				if err := os.Rename(path, other); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(other, path)
			case "hardlink":
				err = os.Link(path, filepath.Join(inventory.path, "other"))
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenRunInventory(inventory.path); !errors.Is(err, errRunInventory) {
				t.Fatalf("opening unsafe inventory = %v", err)
			}
			v := fixtureVerifier(inventory, testBoot, func(context.Context, ChromeRun) (ChromeRevocation, error) {
				t.Fatal("observer called with untrusted inventory")
				return ChromeRevocation{}, nil
			})
			if err := v.VerifyQuiescence(t.Context(), run.Binding.InterruptedService); err == nil {
				t.Fatal("unsafe state yielded proof")
			}
		})
	}
}

func TestChromeRunInventoryConcurrentOperations(t *testing.T) {
	inventory, run := provisionFixture(t)
	other, err := OpenRunInventory(inventory.path)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- inventory.CreateWorkload(t.Context(), run.ID, func(context.Context, ChromeRun) (string, error) {
			close(entered)
			<-release
			return testContainer, nil
		})
	}()
	<-entered
	defer close(release)
	if _, err := other.Reserve(nextBinding(run.Binding)); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("concurrent reserve = %v", err)
	}
	if err := other.CreateWorkload(t.Context(), run.ID, unexpectedCreate(t)); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("concurrent create = %v", err)
	}
	v := fixtureVerifier(other, testBoot, healthySupervisor(testBoot))
	if err := v.VerifyQuiescence(t.Context(), run.Binding.InterruptedService); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("concurrent recovery = %v", err)
	}
	// Release the callback without passing control to another creation.
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := other.CreateWorkload(t.Context(), run.ID, unexpectedCreate(t)); err == nil {
		t.Fatal("confirmed run created twice")
	}
}

func unexpectedCreate(t *testing.T) func(context.Context, ChromeRun) (string, error) {
	t.Helper()
	return func(context.Context, ChromeRun) (string, error) {
		t.Error("unexpected workload creation")
		return "", errors.New("unexpected creation")
	}
}

func TestChromeRunInventorySIGKILL(t *testing.T) {
	for _, point := range []string{"staged", "renamed", "reserved", "created before confirmation", "revocation"} {
		t.Run(point, func(t *testing.T) {
			inventory, run := provisionFixture(t)
			crashInventoryChild(t, inventory, point)
			if point == "staged" {
				if _, err := OpenRunInventory(inventory.path); !errors.Is(err, errRunInventory) {
					t.Fatalf("interrupted staging = %v", err)
				}
				return
			}
			record := readFixtureRun(t, inventory)
			marker := filepath.Join(inventory.path, "fixture-workload")
			inspect := func(context.Context, ChromeRun) error {
				if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
					return errors.New("synthetic workload still exists")
				}
				return nil
			}
			v := fixtureVerifier(inventory, testBoot, healthySupervisor(testBoot))
			v.inspect = inspect
			switch point {
			case "renamed":
				if record.Launch != launchCreating {
					t.Fatalf("published rename read as %+v", record)
				}
			case "reserved":
				if record.Launch != launchReserved {
					t.Fatalf("untouched reservation read as %+v", record)
				}
			case "created before confirmation":
				if record.Launch != launchCreating || record.Run.ContainerID != "" {
					t.Fatalf("unconfirmed creation read as %+v", record)
				}
				if err := v.VerifyQuiescence(t.Context(), run.Binding.InterruptedService); err == nil {
					t.Fatal("synthetic workload survived positive proof")
				}
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			case "revocation":
				if record.RevocationEvent == 0 || record.VerifiedBoot != "" {
					t.Fatalf("interrupted termination read as %+v", record)
				}
			}
			if err := v.VerifyQuiescence(t.Context(), run.Binding.InterruptedService); err != nil {
				t.Fatal(err)
			}
			if err := inventory.CreateWorkload(t.Context(), run.ID, unexpectedCreate(t)); err == nil {
				t.Fatal("sealed run accepted a late launch")
			}
		})
	}
}

func crashInventoryChild(t *testing.T, inventory *RunInventory, point string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChromeInventoryCrashChild$")
	cmd.Env = append(os.Environ(), "GOSUNG_CHROME_CRASH_DIRECTORY="+inventory.path, "GOSUNG_CHROME_CRASH_POINT="+point)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "interrupt now\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("subprocess boundary = %q, %v", line, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Error(err)
	}
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("subprocess exit = %v", err)
	}
}

func TestChromeInventoryCrashChild(t *testing.T) {
	path := os.Getenv("GOSUNG_CHROME_CRASH_DIRECTORY")
	if path == "" {
		t.Skip("subprocess entry point")
	}
	inventory, err := OpenRunInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	record := readFixtureRun(t, inventory)
	pause := func() {
		fmt.Println("interrupt now")
		time.Sleep(15 * time.Second)
		t.Fatal("subprocess was not interrupted")
	}
	switch point := os.Getenv("GOSUNG_CHROME_CRASH_POINT"); point {
	case "staged", "renamed":
		err = inventory.withRecord(func(dir *os.File, record runRecord) error {
			record.Launch = launchCreating
			if err := stageRun(dir, record); err != nil {
				return err
			}
			if point == "renamed" {
				fd := int(dir.Fd())
				if err := syscall.Renameat(fd, inventoryStage, fd, inventoryName); err != nil {
					return err
				}
			}
			pause()
			return nil
		})
	case "reserved":
		pause()
	case "created before confirmation":
		err = inventory.CreateWorkload(t.Context(), record.Run.ID, func(context.Context, ChromeRun) (string, error) {
			if err := os.WriteFile(filepath.Join(path, "fixture-workload"), []byte(testContainer), 0600); err != nil {
				return "", err
			}
			pause()
			return testContainer, nil
		})
	case "revocation":
		v := fixtureVerifier(inventory, testBoot, func(context.Context, ChromeRun) (ChromeRevocation, error) {
			pause()
			return ChromeRevocation{}, nil
		})
		err = v.VerifyQuiescence(t.Context(), record.Run.Binding.InterruptedService)
	default:
		t.Fatalf("unknown subprocess point %q", point)
	}
	t.Fatalf("subprocess returned without SIGKILL: %v", err)
}
