//go:build linux && cgo

package selkies

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/policy"
)

type recoveryClock struct{ clock.Observation }

func (c *recoveryClock) Observe() (clock.Observation, error) { return c.Observation, nil }
func (c *recoveryClock) BootID() (string, error)             { return c.Observation.BootID, nil }
func (*recoveryClock) Synchronized() (bool, error)           { return true, nil }
func (c *recoveryClock) Reference(_ context.Context, boot string) (clock.BootReference, error) {
	return clock.BootReference{BootID: boot, Wall: c.Wall, Elapsed: c.Midpoint()}, nil
}

type recoverySetup struct {
	service    *lifecycle.Service
	path       string
	policy     policy.Policy
	clock      *recoveryClock
	resource   lifecycle.Resource
	id, unused lifecycle.GrantID
	scope      lease.Scope
	status     lifecycle.Status
}

func newRecoverySetup(t *testing.T) recoverySetup {
	t.Helper()
	return newRecoverySetupForBoot(t, testBoot)
}

func newRecoverySetupForBoot(t *testing.T, boot string) recoverySetup {
	t.Helper()
	p, err := policy.ParseYAML([]byte("timezone: UTC\nreward_minutes: 30\ndaily_cutoff: \"19:00\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := &recoveryClock{clock.Observation{
		Wall:   time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC),
		BootID: boot, BootBefore: time.Hour, BootAfter: time.Hour,
	}}
	path := filepath.Join(protectedFixtureDir(t), "gosung.db")
	s, err := lifecycle.OpenServiceWithClock(path, p, f, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.InitializeBy(0); err != nil {
		t.Fatal(err)
	}
	resource := lifecycle.Resource{ID: "chrome", AdapterUID: 61001, WatchdogUID: 61002}
	if err := s.EnrollResource(resource, 0); err != nil {
		t.Fatal(err)
	}
	id, err := s.IssueSimulated("fixture", resource.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	unused, err := s.IssueSimulated("unused", resource.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	scope := lease.Scope{Member: id.Member, Resource: id.Resource, Day: f.Wall.Format(time.DateOnly)}
	if _, err := s.BindWorkload(scope); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("unredeemed workload binding = %v", err)
	}
	status, err := s.AdapterSession(resource.AdapterUID, id, lifecycle.AdapterRedeem)
	if err != nil || status.Session != lifecycle.SessionActive {
		t.Fatalf("explicit redemption = %+v, %v", status, err)
	}
	return recoverySetup{s, path, p, f, resource, id, unused, scope, status}
}

func (f recoverySetup) bind(t *testing.T, scope lease.Scope) (lifecycle.WorkloadBinding, lease.Grant) {
	t.Helper()
	binding, err := f.service.BindWorkload(scope)
	if err != nil || !binding.Valid() || binding.Resource != f.resource || binding.Scope != scope {
		t.Fatalf("trusted binding = %+v, %v", binding, err)
	}
	permit, err := f.service.WatchdogLease(f.resource.WatchdogUID, lease.Request{Scope: scope, Nonce: lease.NewToken()},
		lease.DefaultTiming())
	if err != nil || binding.BootID != permit.BootID || binding.Session != permit.Session ||
		binding.LeaseGeneration != permit.Generation {
		t.Fatalf("binding does not match existing lease: %+v, %v", permit, err)
	}
	return binding, permit
}

func TestChromeScopedServiceRecovery(t *testing.T) {
	for _, changedBoot := range []bool{false, true} {
		name := "same boot"
		if changedBoot {
			name = "simulated changed boot"
		}
		t.Run(name, func(t *testing.T) {
			f := newRecoverySetup(t)
			binding, permit := f.bind(t, f.scope)
			inventory, run := provisionFixtureWithBinding(t, binding)
			if err := inventory.CreateWorkload(t.Context(), run.ID, func(context.Context, ChromeRun) (string, error) {
				return testContainer, nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := f.service.Close(); err != nil {
				t.Fatal(err)
			}
			if changedBoot {
				f.clock.Observation = clock.Observation{
					Wall: f.clock.Wall.Add(time.Minute), BootID: nextBoot,
					BootBefore: time.Minute, BootAfter: time.Minute,
				}
			}
			calls := 0
			v := fixtureVerifier(inventory, f.clock.Observation.BootID,
				func(_ context.Context, r ChromeRun) (ChromeRevocation, error) {
					calls++
					if r.Binding != binding || r.ContainerID != testContainer {
						t.Errorf("recovery asked about %+v", r)
					}
					// This fixture has no real publisher, broker or network.
					return healthyObservation(r, f.clock.Observation.BootID), nil
				})
			var err error
			if changedBoot {
				f.service, err = lifecycle.OpenServiceWithBootRecovery(t.Context(), f.path, f.policy, f.clock, f.clock, v)
			} else {
				f.service, err = lifecycle.OpenServiceWithRecovery(t.Context(), f.path, f.policy, f.clock, v)
			}
			if f.service == nil {
				t.Fatal(err)
			}
			defer f.service.Close()
			if err != nil || f.service.State() != lifecycle.ServiceReady || calls != 1 {
				t.Fatalf("scoped recovery = %s, %v, %d proof calls", f.service.State(), err, calls)
			}
			status, err := f.service.Inspect(f.id, f.id.Member, f.id.Resource)
			if err != nil || status.Grant != lifecycle.GrantRedeemed || status.Session != lifecycle.SessionForfeited ||
				!status.RedeemedAt.Equal(f.status.RedeemedAt) || !status.Deadline.Equal(f.status.Deadline) {
				t.Fatalf("recovery changed original redemption: %+v, %v", status, err)
			}
			if _, err := f.service.IssueEligible(f.id.Member, "other-resource"); !errors.Is(err, lifecycle.ErrDenied) {
				t.Fatalf("existing daily consumption lost: %v", err)
			}
			replay := lease.Request{Scope: f.scope, Nonce: permit.Nonce, Generation: permit.Generation, Session: permit.Session}
			if _, err := f.service.WatchdogLease(f.resource.WatchdogUID, replay, lease.DefaultTiming()); !errors.Is(err, lifecycle.ErrDenied) {
				t.Fatalf("prior lease accepted after recovery: %v", err)
			}
			replay.Nonce, replay.Generation, replay.Session = lease.NewToken(), "", ""
			if _, err := f.service.WatchdogLease(f.resource.WatchdogUID, replay, lease.DefaultTiming()); !errors.Is(err, lifecycle.ErrDenied) {
				t.Fatalf("forfeited redemption accepted via first acquire: %v", err)
			}
			if status, err := f.service.Inspect(f.unused, f.unused.Member, f.unused.Resource); err != nil ||
				status.Grant != lifecycle.GrantIssued {
				t.Fatalf("unused eligibility changed: %+v, %v", status, err)
			}
			if _, err := f.service.AdapterSession(f.resource.AdapterUID, f.unused, lifecycle.AdapterRedeem); err != nil {
				t.Fatal(err)
			}
			newScope := f.scope
			newScope.Member = f.unused.Member
			next, _ := f.bind(t, newScope)
			stale := lease.Request{Scope: newScope, Nonce: lease.NewToken(), Generation: permit.Generation, Session: next.Session}
			if _, err := f.service.WatchdogLease(f.resource.WatchdogUID, stale, lease.DefaultTiming()); !errors.Is(err, lifecycle.ErrDenied) {
				t.Fatalf("old generation authorized current redemption: %v", err)
			}
			if _, err := inventory.Reserve(next); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestChromeScopedServiceRecoveryKeepsLockdown(t *testing.T) {
	for _, reason := range []string{"missing inventory", "second enrollment", "prior clock fault", "unconfirmed network"} {
		t.Run(reason, func(t *testing.T) {
			f := newRecoverySetup(t)
			binding, prior := f.bind(t, f.scope)
			inventory, _ := provisionFixtureWithBinding(t, binding)
			wantCalls := 0
			switch reason {
			case "missing inventory":
				inventory = &RunInventory{path: filepath.Join(protectedFixtureDir(t), "missing")}
			case "second enrollment":
				resource := lifecycle.Resource{ID: "unrelated", AdapterUID: 61003, WatchdogUID: 61004}
				if err := f.service.EnrollResource(resource, 0); err != nil {
					t.Fatal(err)
				}
				if _, err := f.service.BindWorkload(f.scope); !errors.Is(err, lifecycle.ErrAdapterDenied) {
					t.Fatalf("workload binding for multiple enrollments = %v", err)
				}
			case "prior clock fault":
				f.clock.Wall = f.clock.Wall.Add(-time.Hour)
				if _, err := f.service.Status(f.id, f.id.Member, f.id.Resource); !errors.Is(err, lifecycle.ErrClockFault) {
					t.Fatalf("clock regression = %v", err)
				}
			case "unconfirmed network":
				wantCalls = 1
			}
			if err := f.service.Close(); err != nil {
				t.Fatal(err)
			}
			calls := 0
			v := fixtureVerifier(inventory, testBoot, func(_ context.Context, run ChromeRun) (ChromeRevocation, error) {
				calls++
				p := healthyObservation(run, testBoot)
				p.NetworkClosed = false
				return p, nil
			})
			for range 2 {
				s, err := lifecycle.OpenServiceWithRecovery(t.Context(), f.path, f.policy, f.clock, v)
				if s != nil {
					defer s.Close()
				}
				if err == nil || s == nil || s.State() != lifecycle.ServiceLocked ||
					s.Admit(f.id, f.id.Member, f.id.Resource) || calls != wantCalls {
					t.Fatalf("lockdown after %s = %p, %v, %d calls", reason, s, err, calls)
				}
				req := lease.Request{Scope: f.scope, Nonce: prior.Nonce, Generation: prior.Generation, Session: prior.Session}
				if _, err := s.WatchdogLease(f.resource.WatchdogUID, req, lease.DefaultTiming()); !errors.Is(err, lifecycle.ErrServiceLocked) {
					t.Fatalf("old lease escaped lockdown: %v", err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
