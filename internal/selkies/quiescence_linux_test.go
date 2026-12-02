//go:build linux && cgo

package selkies

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"gosung/internal/lease"
)

type fixtureSupervisor func(context.Context, ChromeRun) (ChromeRevocation, error)

func (f fixtureSupervisor) FenceAndObserve(ctx context.Context, run ChromeRun) (ChromeRevocation, error) {
	return f(ctx, run)
}

func healthyObservation(run ChromeRun, boot string) ChromeRevocation {
	return ChromeRevocation{
		Run: run, ObservedBoot: boot, LaunchSettled: true, PublishersAndPermitsFenced: true,
		AdmissionClosed: true, NetworkClosed: true, NoUnresolvedFault: true,
	}
}

func healthySupervisor(boot string) fixtureSupervisor {
	return func(_ context.Context, run ChromeRun) (ChromeRevocation, error) {
		return healthyObservation(run, boot), nil
	}
}

func fixtureVerifier(i *RunInventory, boot string, supervisor fixtureSupervisor) *ChromeQuiescenceVerifier {
	return &ChromeQuiescenceVerifier{
		inventory: i, supervisor: supervisor, bootID: func() (string, error) { return boot, nil },
		inspect: func(context.Context, ChromeRun) error { return nil },
	}
}

func TestChromeQuiescenceRejectsIncompleteOrStaleProof(t *testing.T) {
	for name, breakProof := range map[string]func(*ChromeRevocation){
		"stale run":            func(p *ChromeRevocation) { p.Run.ID = lease.NewToken() },
		"stale generation":     func(p *ChromeRevocation) { p.Run.Binding.LeaseGeneration = lease.NewToken() },
		"wrong prior boot":     func(p *ChromeRevocation) { p.ObservedBoot = testBoot },
		"outstanding permits":  func(p *ChromeRevocation) { p.PublishersAndPermitsFenced = false },
		"admission unverified": func(p *ChromeRevocation) { p.AdmissionClosed = false },
		"network unverified":   func(p *ChromeRevocation) { p.NetworkClosed = false },
		"unresolved launch":    func(p *ChromeRevocation) { p.LaunchSettled = false },
		"unresolved fault":     func(p *ChromeRevocation) { p.NoUnresolvedFault = false },
	} {
		t.Run(name, func(t *testing.T) {
			inventory, run := provisionFixture(t)
			v := fixtureVerifier(inventory, nextBoot, func(_ context.Context, r ChromeRun) (ChromeRevocation, error) {
				p := healthyObservation(r, nextBoot)
				breakProof(&p)
				return p, nil
			})
			v.inspect = func(context.Context, ChromeRun) error {
				t.Error("runtime inspection used after insufficient fencing evidence")
				return nil
			}
			if err := v.VerifyQuiescence(t.Context(), run.Binding.InterruptedService); err == nil {
				t.Fatal("incomplete evidence verified")
			}
			r := readFixtureRun(t, inventory)
			if r.RevocationEvent != run.Binding.SafetyEvent || r.VerifiedBoot != "" {
				t.Fatalf("unresolved termination not retained: %+v", r)
			}
			if _, err := inventory.Reserve(nextBinding(run.Binding)); err == nil {
				t.Fatal("unverified run replaced")
			}
		})
	}
}

func TestChromeQuiescenceRepeatedAndStaleAuthorities(t *testing.T) {
	inventory, run := provisionFixture(t)
	calls := 0
	healthy := true
	v := fixtureVerifier(inventory, testBoot, func(_ context.Context, r ChromeRun) (ChromeRevocation, error) {
		calls++
		p := healthyObservation(r, testBoot)
		p.NetworkClosed = healthy
		return p, nil
	})
	previous := run.Binding.InterruptedService
	previous.SafetyEvent++ // For example, a later CLEAN checkpoint.
	wrong := previous
	wrong.Resource.WatchdogUID++
	if err := v.VerifyQuiescence(t.Context(), wrong); err == nil || calls != 0 {
		t.Fatalf("mismatched enrollment triggered verification: %d, %v", calls, err)
	}
	for range 2 {
		if err := v.VerifyQuiescence(t.Context(), previous); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.VerifyQuiescence(t.Context(), run.Binding.InterruptedService); err == nil || calls != 2 {
		t.Fatalf("stale safety event triggered verification: %d, %v", calls, err)
	}
	healthy = false
	if err := v.VerifyQuiescence(t.Context(), previous); err == nil {
		t.Fatal("cached proof ignored newly unresolved network evidence")
	}
	binding := nextBinding(run.Binding)
	if _, err := inventory.Reserve(binding); err == nil {
		t.Fatal("failed recheck allowed replacement using previous proof")
	}
	healthy = true
	if err := v.VerifyQuiescence(t.Context(), previous); err != nil {
		t.Fatal(err)
	}
	reused := binding
	reused.LeaseGeneration = run.Binding.LeaseGeneration
	if _, err := inventory.Reserve(reused); err == nil {
		t.Fatal("old lease generation used for new authority")
	}
	next, err := inventory.Reserve(binding)
	if err != nil || next.ID == run.ID || next.Binding != binding {
		t.Fatalf("new authority reservation = %+v, %v", next, err)
	}
	if _, err := inventory.Reserve(run.Binding); err == nil {
		t.Fatal("replayed binding replaced new run")
	}
	if err := inventory.CreateWorkload(t.Context(), run.ID, unexpectedCreate(t)); err == nil {
		t.Fatal("replayed run opened creation")
	}
	if err := v.VerifyQuiescence(t.Context(), previous); err == nil {
		t.Fatal("stale recovery matched successor inventory")
	}
}

func TestChromeQuiescencePreservesIndependentFault(t *testing.T) {
	inventory, run := provisionFixture(t)
	if err := inventory.RecordFault(run.ID, WatchdogFault); err != nil {
		t.Fatal(err)
	}
	if err := inventory.RecordFault(run.ID, AdmissionFault); err != nil {
		t.Fatal(err)
	}
	v := fixtureVerifier(inventory, nextBoot, func(context.Context, ChromeRun) (ChromeRevocation, error) {
		t.Error("recorded fault bypassed by supervisor")
		return ChromeRevocation{}, nil
	})
	for range 2 {
		if err := v.VerifyQuiescence(t.Context(), run.Binding.InterruptedService); err == nil ||
			!strings.Contains(err.Error(), "watchdog fault") {
			t.Fatalf("recorded fault verification = %v", err)
		}
	}
	if got := readFixtureRun(t, inventory); got.Fault != WatchdogFault || got.VerifiedBoot != "" {
		t.Fatalf("recorded fault changed: %+v", got)
	}
	if err := inventory.CreateWorkload(t.Context(), run.ID, unexpectedCreate(t)); err == nil {
		t.Fatal("faulted run created workload")
	}
}

func TestChromeQuiescenceScopedProcessFixture(t *testing.T) {
	inventory, run := provisionFixture(t)
	start := func() *exec.Cmd {
		t.Helper()
		cmd := exec.Command("/usr/bin/sleep", "30")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		return cmd
	}
	prior, unrelated := start(), start()
	v := fixtureVerifier(inventory, testBoot, healthySupervisor(testBoot))
	v.inspect = func(_ context.Context, inspected ChromeRun) error {
		if inspected.ID != run.ID {
			return errors.New("fixture process identity mismatch")
		}
		// This fixture holds the process handle from Start through Wait.
		// It never reopens a numeric PID to identify the old process.
		if err := prior.Process.Signal(syscall.Signal(0)); !errors.Is(err, os.ErrProcessDone) {
			return errors.New("prior fixture process survives or is unverified")
		}
		return nil
	}
	previous := run.Binding.InterruptedService
	if err := v.VerifyQuiescence(t.Context(), previous); err == nil {
		t.Fatal("surviving subprocess yielded proof")
	}
	if err := prior.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = prior.Wait()
	if err := v.VerifyQuiescence(t.Context(), previous); err != nil {
		t.Fatal(err)
	}
	if err := unrelated.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("unrelated fixture was affected: %v", err)
	}
}

func TestChromeQuiescenceScopedContainerQueries(t *testing.T) {
	_, run := provisionFixture(t)
	for _, confirmed := range []bool{false, true} {
		if confirmed {
			run.ContainerID = testContainer
		}
		want := []string{"name=" + run.ContainerName(), "label=" + run.ContainerLabel()}
		if confirmed {
			want = append(want, "id="+testContainer)
		}
		var called []string
		if err := verifyNoContainers(run, func(args ...string) ([]byte, error) {
			if !slices.Equal(args[:len(args)-1], []string{"container", "ls", "--all", "--quiet", "--no-trunc", "--filter"}) {
				t.Fatalf("unexpected Docker query: %v", args)
			}
			called = append(called, args[len(args)-1])
			return nil, nil
		}); err != nil || !slices.Equal(called, want) {
			t.Fatalf("scoped Docker queries = %v, %v", called, err)
		}
		for _, match := range want {
			if err := verifyNoContainers(run, func(args ...string) ([]byte, error) {
				if args[len(args)-1] == match {
					// A different container occupying a reserved name or
					// label remains ambiguous, even if it is stopped.
					return []byte(strings.Repeat("b", 64) + "\n"), nil
				}
				return nil, nil
			}); err == nil {
				t.Fatalf("surviving or reused selector %s accepted", match)
			}
		}
	}
	if err := verifyNoContainers(run, func(...string) ([]byte, error) { return nil, os.ErrPermission }); err == nil {
		t.Fatal("unavailable Docker observation accepted")
	}
}

func TestChromeQuiescenceCgroupEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approved.scope")
	if err := verifyEmptyGroup(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := verifyEmptyGroup(path); err == nil {
		t.Fatal("missing cgroup events in existing scope accepted")
	}
	for _, events := range []string{"populated 1\nfrozen 0\n", "populated 0 ", "populated 0\nfrozen 0\n"} {
		if err := os.WriteFile(filepath.Join(path, "cgroup.events"), []byte(events), 0600); err != nil {
			t.Fatal(err)
		}
		if err := verifyEmptyGroup(path); (err == nil) != strings.HasPrefix(events, "populated 0\n") {
			t.Fatalf("cgroup.events %q = %v", events, err)
		}
	}
}
