package lifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

const enrolledAdapter = 31001
const enrolledWatchdog = 31002

func leaseSession(t *testing.T, s *Service, id string) lease.Request {
	t.Helper()
	if err := s.EnrollResource(Resource{ID: id, AdapterUID: enrolledAdapter, WatchdogUID: enrolledWatchdog}, 0); err != nil {
		t.Fatal(err)
	}
	grant, err := s.IssueSimulated("member", id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := s.AdapterSession(enrolledAdapter, grant, AdapterRedeem); err != nil || status.Session != SessionActive {
		t.Fatalf("redeem for lease: %+v, %v", status, err)
	}
	return lease.Request{Scope: lease.Scope{Member: grant.Member, Resource: id, Day: "2024-02-15"}, Nonce: lease.NewToken()}
}

func TestLeaseServiceRoleScopeRenewalAndRevocation(t *testing.T) {
	f := serviceClock()
	s := readyService(t, servicePath(t), f)
	request := leaseSession(t, s, "desk")
	timing := lease.DefaultTiming()
	grant, err := s.WatchdogLease(enrolledWatchdog, request, timing)
	if err != nil || !grant.Valid() || grant.Expires-grant.Issued != lease.MaxDuration {
		t.Fatalf("initial grant = %+v, %v", grant, err)
	}
	if _, err := s.WatchdogLease(enrolledAdapter, request, timing); !errors.Is(err, ErrAdapterDenied) {
		t.Fatalf("adapter used watchdog authority: %v", err)
	}
	if err := s.EnrollResource(Resource{ID: "elsewhere", AdapterUID: 32001, WatchdogUID: 32002}, 0); err != nil {
		t.Fatal(err)
	}
	for _, modify := range []func(*lease.Request){
		func(r *lease.Request) { r.Scope.Resource = "elsewhere" },
		func(r *lease.Request) { r.Scope.Member = "other" },
		func(r *lease.Request) { r.Scope.Day = "2024-02-16" },
		func(r *lease.Request) { r.Scope.Resource = "unknown" },
	} {
		bad := request
		modify(&bad)
		if got, err := s.WatchdogLease(enrolledWatchdog, bad, timing); err == nil || got.Valid() {
			t.Fatalf("unbound scope = %+v, %v", got, err)
		}
	}
	request.Generation, request.Session, request.Nonce = grant.Generation, grant.Session, lease.NewToken()
	f.advance(lease.MaxRenewal, lease.MaxRenewal)
	renewed, err := s.WatchdogLease(enrolledWatchdog, request, timing)
	if err != nil || renewed.Session != grant.Session || renewed.Generation != grant.Generation ||
		renewed.SessionEnd != grant.SessionEnd || renewed.WallEnd != grant.WallEnd ||
		renewed.Expires-grant.Expires != lease.MaxRenewal {
		t.Fatalf("renewed = %+v, %v", renewed, err)
	}
	bad := request
	bad.Session = lease.NewToken()
	if _, err := s.WatchdogLease(enrolledWatchdog, bad, timing); !errors.Is(err, ErrDenied) {
		t.Fatalf("different session renewed: %v", err)
	}
	wallDay, _ := s.store.policy.CalendarDay(grant.WallEnd)
	id := GrantID{Member: request.Scope.Member, Resource: request.Scope.Resource, Day: wallDay}
	if terminal, err := s.RevokeBy(id, 0); err != nil || terminal.Session != SessionForfeited {
		t.Fatalf("revoke during outstanding lease = %+v, %v", terminal, err)
	}
	request.Nonce = lease.NewToken()
	if _, err := s.WatchdogLease(enrolledWatchdog, request, timing); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked lease renewed: %v", err)
	}
}

func TestLeaseNearCutoffAndElapsedSessionDeadline(t *testing.T) {
	for _, wallAdvance := range []time.Duration{800 * time.Millisecond, 2200 * time.Millisecond} {
		t.Run(wallAdvance.String(), func(t *testing.T) {
			f := &fakeClock{sample: syntheticSample(sqliteLocal(18, 59).Add(57 * time.Second))}
			s := readyService(t, servicePath(t), f)
			request := leaseSession(t, s, "desk")
			timing := lease.DefaultTiming()
			first, err := s.WatchdogLease(enrolledWatchdog, request, timing)
			if err != nil || first.Expires-first.Issued != 3*time.Second {
				t.Fatalf("cutoff grant = %+v, %v", first, err)
			}
			f.advance(time.Second, wallAdvance)
			request.Generation, request.Session, request.Nonce = first.Generation, first.Session, lease.NewToken()
			next, err := s.WatchdogLease(enrolledWatchdog, request, timing)
			want := min(2*time.Second, 3*time.Second-wallAdvance)
			if err != nil || next.Expires-next.Issued != want || next.Expires > first.SessionEnd {
				t.Fatalf("renewed lifetime = %s, %v; want %s", next.Expires-next.Issued, err, want)
			}
			f.advance(2*time.Second, want)
			request.Nonce = lease.NewToken()
			if _, err := s.WatchdogLease(enrolledWatchdog, request, timing); !errors.Is(err, ErrDenied) {
				t.Fatalf("lease at original deadline = %v", err)
			}
		})
	}
}

func TestLeaseGenerationChangesAndDrainingDenies(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	request := leaseSession(t, s, "desk")
	timing := lease.DefaultTiming()
	original, err := s.WatchdogLease(enrolledWatchdog, request, timing)
	if err != nil {
		t.Fatal(err)
	}
	request.Generation, request.Session, request.Nonce = original.Generation, original.Session, lease.NewToken()
	draining := make(chan struct{})
	release := make(chan struct{})
	shutdown := make(chan error, 1)
	go func() {
		shutdown <- s.Shutdown(context.Background(), testQuiescer(func(context.Context) error {
			close(draining)
			<-release
			return nil // This test never publishes an external authorization.
		}))
	}()
	select {
	case <-draining:
	case err := <-shutdown:
		t.Fatalf("shutdown did not reach DRAINING: %v", err)
	}
	_, err = s.WatchdogLease(enrolledWatchdog, request, timing)
	close(release)
	if !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("lease renewed during drain: %v", err)
	}
	if err := <-shutdown; err != nil {
		t.Fatal(err)
	}
	s = openTestService(t, path, f, false, nil)
	if _, err := s.WatchdogLease(enrolledWatchdog, request, timing); !errors.Is(err, ErrDenied) {
		t.Fatalf("stale generation renewed after restart: %v", err)
	}
	request.Generation, request.Session, request.Nonce = "", "", lease.NewToken()
	next, err := s.WatchdogLease(enrolledWatchdog, request, timing)
	if err != nil || next.Generation == original.Generation || next.Session != original.Session {
		t.Fatalf("fresh generation changed immutable session: %+v, %v", next, err)
	}
}

func TestLeaseControllerClockFaultAndBootChange(t *testing.T) {
	for _, reboot := range []bool{false, true} {
		f := serviceClock()
		s := readyService(t, servicePath(t), f)
		request := leaseSession(t, s, "desk")
		timing := lease.DefaultTiming()
		if reboot {
			f.reboot(secondBootID, sqliteLocal(12, 0))
		} else {
			f.advance(time.Second, 4*time.Second)
		}
		if _, err := s.WatchdogLease(enrolledWatchdog, request, timing); !errors.Is(err, ErrClockFault) {
			t.Fatalf("reboot=%v granted despite bad clock: %v", reboot, err)
		}
		if s.State() != ServiceLocked {
			t.Fatal("clock fault left service ready")
		}
	}
}

func TestConcurrentLeaseRenewalAndRecovery(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	req := leaseSession(t, s, "desk")
	timing := lease.DefaultTiming()
	original, err := s.WatchdogLease(enrolledWatchdog, req, timing)
	if err != nil {
		t.Fatal(err)
	}
	unredeemed, err := s.IssueSimulated("still-eligible", "desk", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestService(t, path, f, false, ErrServiceLocked)
	observing, proceed := make(chan struct{}), make(chan struct{})
	s.store.sqlite.clock = testClockFunc(func() (clock.Observation, error) {
		s.store.sqlite.clock = f
		close(observing)
		<-proceed
		return f.Observe()
	})
	recovered := make(chan error, 1)
	go func() { recovered <- s.RecoverBy(0) }()
	select {
	case <-observing:
	case err := <-recovered:
		t.Fatalf("recovery did not reach the clock check: %v", err)
	}
	req.Generation, req.Session, req.Nonce = original.Generation, original.Session, lease.NewToken()
	_, err = s.WatchdogLease(enrolledWatchdog, req, timing)
	close(proceed)
	if !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("renewed during recovery: %v", err)
	}
	if err := <-recovered; err != nil {
		t.Fatal(err)
	}
	req.Generation, req.Session, req.Nonce = "", "", lease.NewToken()
	if _, err := s.WatchdogLease(enrolledWatchdog, req, timing); !errors.Is(err, ErrDenied) {
		t.Fatalf("forfeited session authorized after recovery: %v", err)
	}
	if status, err := s.AdapterSession(enrolledAdapter, unredeemed, AdapterRedeem); err != nil || status.Session != SessionActive {
		t.Fatalf("recovery damaged unredeemed eligibility: %+v, %v", status, err)
	}
	req.Scope.Member, req.Nonce = unredeemed.Member, lease.NewToken()
	fresh, err := s.WatchdogLease(enrolledWatchdog, req, timing)
	if err != nil || fresh.Generation == original.Generation {
		t.Fatalf("recovery did not establish a new generation: %+v, %v", fresh, err)
	}
}
