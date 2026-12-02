package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
	"gosung/internal/policy"
)

type fixtureBootSync struct {
	boot      string
	ref       clock.BootReference
	available func() (bool, error)
	query     func() error
}

func (b *fixtureBootSync) BootID() (string, error) { return b.boot, nil }
func (b *fixtureBootSync) Synchronized() (bool, error) {
	if b.available != nil {
		return b.available()
	}
	return true, nil
}
func (b *fixtureBootSync) Reference(_ context.Context, boot string) (clock.BootReference, error) {
	if b.query != nil {
		if err := b.query(); err != nil {
			return clock.BootReference{}, err
		}
	}
	if b.boot != boot {
		return clock.BootReference{}, errors.New("unexpected requested boot")
	}
	return b.ref, nil
}

func bootFixture(f *fakeClock, now time.Time) *fixtureBootSync {
	f.reboot(secondBootID, now)
	sample, _ := f.Observe()
	return &fixtureBootSync{boot: sample.BootID, ref: clock.BootReference{
		BootID: sample.BootID, Wall: sample.Wall.UTC(), Elapsed: sample.Midpoint(),
	}}
}

func bootAttempt(t *testing.T, path string, f clock.Source, b *fixtureBootSync, proof InterruptionVerifier, want error) *Service {
	t.Helper()
	s, err := prepareService(path, sqlitePolicy(t, "America/New_York"), f, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	err = s.startRecoveryAttempt(context.Background(), proof, &bootRecovery{sync: b, target: b.boot, reference: &b.ref})
	if !errors.Is(err, want) || want == nil && s.State() != ServiceReady || want != nil && s.State() != ServiceLocked {
		t.Fatalf("boot recovery = %v, %s; want %v", err, s.State(), want)
	}
	return s
}

func checkBootBaseline(t *testing.T, s *Service, want string, events int) {
	t.Helper()
	var boot string
	err := s.store.sqlite.db.QueryRow(`SELECT e.boot_id FROM clock_state s JOIN clock_events e ON e.id=s.event_id`).Scan(&boot)
	if err != nil || boot != want {
		t.Fatalf("durable baseline boot = %q, %v; want %q", boot, err, want)
	}
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events", events)
}

func TestCrossBootRecoveryWaitsForSynchronization(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	unused := serviceIssue(t, old, "unused")
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	// The provisional wall clock can be badly wrong before timesyncd.
	b := bootFixture(f, sqliteLocal(12, 15))
	f.reboot(secondBootID, time.Unix(0, 0))
	var probes, queries atomic.Int32
	b.available = func() (bool, error) {
		switch probes.Add(1) {
		case 1:
			return false, nil
		case 2:
			return false, errors.New("time source temporarily unavailable")
		default:
			return true, nil
		}
	}
	unavailable := make(chan struct{})
	resume := make(chan struct{})
	b.query = func() error {
		if queries.Add(1) == 1 {
			close(unavailable)
			return errors.New("journal not yet available")
		}
		<-resume
		return nil
	}
	p := sqlitePolicy(t, "America/New_York")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type openResult struct {
		s   *Service
		err error
	}
	opened := make(chan openResult, 1)
	go func() {
		s, err := OpenServiceWithBootRecovery(ctx, path, p, f, b, nil)
		opened <- openResult{s, err}
	}()
	select {
	case <-unavailable:
	case result := <-opened:
		t.Fatalf("returned before trusted reference: %v", result.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// A blocked startup has already settled its wait and retains both locks.
	if contender, err := openService(path, p, f, false); contender != nil || !errors.Is(err, ErrServiceOwnership) {
		t.Errorf("second service acquired ownership during synchronization: %p, %v", contender, err)
	}
	raw := rawServiceDB(t, path)
	var events int
	if err := raw.QueryRow("SELECT count(*) FROM clock_events").Scan(&events); err != nil || events != 1 {
		t.Errorf("provisional time persisted clock events: %d, %v", events, err)
	}
	f.reboot(secondBootID, b.ref.Wall)
	close(resume)
	select {
	case result := <-opened:
		if result.s != nil {
			defer result.s.Close()
		}
		if result.err != nil || result.s == nil || result.s.State() != ServiceReady {
			t.Fatalf("automatic recovery after synchronization: %v", result.err)
		}
		checkBootBaseline(t, result.s, secondBootID, 2)
		assertClockSQLCount(t, result.s.store, "SELECT count(*) FROM admin_events WHERE kind = 'recovered'", 0)
		serviceRedeem(t, result.s, unused)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestCrossBootRecoveryRejectsBadTimeAndFaults(t *testing.T) {
	for _, kind := range []string{"invalid boot ID", "mismatched reference boot", "future elapsed reference",
		"historical rollback", "forward discontinuity", "recorded clock fault"} {
		t.Run(kind, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			if kind == "recorded clock fault" {
				f.advance(time.Minute, time.Minute+3*time.Second)
				if _, err := old.IssueEligible("fault", sqliteResource); !errors.Is(err, ErrClockFault) {
					t.Fatal(err)
				}
			}
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			b := bootFixture(f, sqliteLocal(12, 15))
			want := error(ErrClockFault)
			reason := faultDrift
			switch kind {
			case "invalid boot ID":
				b.boot = "invalid"
				want = ErrClockObservation
			case "mismatched reference boot":
				b.ref.BootID = syntheticBootID
				reason = faultBoot
			case "future elapsed reference":
				b.ref.Elapsed += time.Second
				reason = faultSample
			case "historical rollback":
				b = bootFixture(f, sqliteLocal(11, 59))
			case "forward discontinuity":
				f.reboot(secondBootID, sqliteLocal(12, 15).AddDate(0, 0, 1))
			}
			s := bootAttempt(t, path, f, b, rejectUnexpectedVerifier(t), want)
			assertSafety(t, s, safetyFaulted)
			if kind != "invalid boot ID" {
				assertClockReason(t, s.store, reason, false)
			}
			assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind='recovered'", 0)
		})
	}
}

func TestCrossBootRecoveryCalendarHistoryAndLeases(t *testing.T) {
	for _, kind := range []string{"original day", "after cutoff", "next day", "clean shutdown"} {
		t.Run(kind, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			request := leaseSession(t, old, sqliteResource)
			grant, err := old.WatchdogLease(enrolledWatchdog, request, lease.DefaultTiming())
			if err != nil {
				t.Fatal(err)
			}
			unused := serviceIssue(t, old, "unused")
			if kind == "clean shutdown" {
				err = old.Shutdown(context.Background(), syntheticQuiesced)
			} else {
				err = old.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			wall := sqliteLocal(12, 10)
			if kind == "after cutoff" {
				wall = sqliteLocal(19, 10)
			} else if kind == "next day" {
				wall = wall.AddDate(0, 0, 1)
			}
			b := bootFixture(f, wall)
			s := bootAttempt(t, path, f, b, fixtureInterruptionVerifier(func(_ context.Context, previous InterruptedService) error {
				if previous.BootID != syntheticBootID || previous.Epoch == "" {
					t.Errorf("invalid previous-workload scope: %+v", previous)
				}
				return nil // Synthetic permit was never sent to an external gate.
			}), nil)
			checkBootBaseline(t, s, secondBootID, 2)
			prior := GrantID{Member: request.Scope.Member, Resource: sqliteResource, Day: unused.Day}
			original := Status{Grant: GrantRedeemed, Session: SessionActive, RedeemedAt: sqliteLocal(12, 0), Deadline: grant.WallEnd}
			assertForfeited(t, s.store, prior, original)
			var elapsed time.Duration
			if err := s.store.sqlite.db.QueryRow("SELECT boot_deadline FROM grants WHERE member = ?", prior.Member).Scan(&elapsed); err != nil ||
				elapsed != grant.SessionEnd {
				t.Fatalf("old elapsed deadline = %s, %v; want %s", elapsed, err, grant.SessionEnd)
			}
			before, _ := f.Observe()
			if _, err := lease.Accept(request, grant, enrolledWatchdog, before, before); !errors.Is(err, lease.ErrInvalid) {
				t.Fatalf("old boot reply accepted: %v", err)
			}
			request.Generation, request.Session = grant.Generation, grant.Session
			if _, err := s.WatchdogLease(enrolledWatchdog, request, lease.DefaultTiming()); !errors.Is(err, ErrDenied) {
				t.Fatalf("old renewal accepted: %v", err)
			}
			switch kind {
			case "next day":
				got, err := s.Inspect(unused, unused.Member, unused.Resource)
				if err != nil || got.Grant != GrantExpired {
					t.Fatalf("unused reward carried over: %+v, %v", got, err)
				}
				assertClockSQLCount(t, s.store, "SELECT count(*) FROM grants", 2)
			case "after cutoff":
				if _, err := s.Redeem(unused, unused.Member, unused.Resource); !errors.Is(err, policy.ErrCutoffReached) {
					t.Fatalf("redeem after cutoff: %v", err)
				}
			default:
				if _, err := s.IssueEligible(prior.Member, "other-resource"); !errors.Is(err, ErrDenied) {
					t.Fatalf("current-day consumption lost: %v", err)
				}
				serviceRedeem(t, s, unused)
			}
		})
	}
}

func TestCrossBootRecoveryDefersAmbiguousCalendarBoundary(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	b := bootFixture(f, sqliteLocal(0, 0).AddDate(0, 0, 1))
	s := bootAttempt(t, path, f, b, nil, errBootTimePending)
	checkBootBaseline(t, s, syntheticBootID, 1)
	f.advance(8*time.Second, 8*time.Second)
	if err := s.startRecoveryAttempt(context.Background(), nil, &bootRecovery{sync: b, target: b.boot, reference: &b.ref}); err != nil {
		t.Fatal(err)
	}
	checkBootBaseline(t, s, secondBootID, 2)
}

func TestCrossBootRecoveryRetainsProtectedWallHighWater(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	f.advance(10*time.Second, 10*time.Second)
	serviceIssue(t, old, "unused")
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	high := sqliteLocal(12, 0).Add(10 * time.Second)
	b := bootFixture(f, high.Add(-2*time.Second))
	s := bootAttempt(t, path, f, b, nil, nil)
	err := s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
		state, _, err := loadClockState(tx)
		if err == nil && (!state.wallHigh.Equal(high) || !state.baseline.Wall.Equal(b.ref.Wall)) {
			t.Errorf("trusted wall high water = %s, baseline = %s", state.wallHigh, state.baseline.Wall)
		}
		return nil, err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCrossBootRecoveryWithholdsAuthorityDuringStorageContention(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	request := leaseSession(t, old, sqliteResource)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	b := bootFixture(f, sqliteLocal(12, 10))
	s, err := prepareService(path, sqlitePolicy(t, "America/New_York"), f, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db, err := sql.Open("sqlite3", sqliteURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	held, done := make(chan *sql.Tx, 1), make(chan error, 1)
	go func() {
		proof := fixtureInterruptionVerifier(func(context.Context, InterruptedService) error {
			tx, err := db.Begin()
			if err == nil {
				held <- tx
			}
			return err
		})
		done <- s.startRecoveryAttempt(context.Background(), proof, &bootRecovery{sync: b, target: b.boot, reference: &b.ref})
	}()
	var tx *sql.Tx
	select {
	case tx = <-held:
	case err := <-done:
		t.Fatalf("failed before contention: %v", err)
	}
	defer tx.Rollback()
	if _, err := s.WatchdogLease(enrolledWatchdog, request, lease.DefaultTiming()); !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("authority escaped while writer held lock: %v", err)
	}
	select {
	case err := <-done:
		t.Fatalf("recovery returned before writer released: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkBootBaseline(t, s, secondBootID, 2)
}

func TestCrossBootRecoveryRequiresWorkloadProofAndResolvedEvidence(t *testing.T) {
	for _, mode := range []string{"interruption-with-workload", "fault-write", "evidence-fault-write"} {
		t.Run(mode, func(t *testing.T) {
			path := servicePath(t)
			crashServiceChild(t, path, mode)
			f := serviceClock()
			b := bootFixture(f, sqliteLocal(12, 15))
			var verifier InterruptionVerifier
			if mode != "interruption-with-workload" {
				verifier = rejectUnexpectedVerifier(t)
			}
			s := bootAttempt(t, path, f, b, verifier, ErrServiceLocked)
			assertSafety(t, s, safetyFaulted)
			checkBootBaseline(t, s, syntheticBootID, 1)
			record := readServiceEvidence(t, s)
			if mode != "interruption-with-workload" && record.BlockedBy.Sequence == 0 {
				t.Fatal("changed boot discarded unresolved evidence")
			}
		})
	}
}

func TestCrossBootRecoveryPreservesSameBootClockAndSuspendChecks(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	b := bootFixture(f, sqliteLocal(12, 10))
	s := bootAttempt(t, path, f, b, nil, nil)
	grant := serviceIssue(t, s, "recovered")
	original := serviceRedeem(t, s, grant)
	// Boottime advances through suspend on the new boot.
	f.advance(30*time.Minute, 30*time.Minute-2*time.Second)
	status, err := s.Status(grant, grant.Member, grant.Resource)
	if err != nil || status.Session != SessionExpired || !status.Deadline.Equal(original.Deadline) {
		t.Fatalf("suspend-aware deadline = %+v, %v", status, err)
	}
	// This is a cumulative three-second offset from the recovered baseline.
	f.advance(time.Second, 0)
	if _, err := s.Status(grant, grant.Member, grant.Resource); !errors.Is(err, ErrClockFault) {
		t.Fatalf("cumulative deviation after reboot = %v", err)
	}
	assertClockReason(t, s.store, faultDrift, false)
}

func TestCrossBootRecoveryCrashBoundaries(t *testing.T) {
	for _, stage := range []string{"waiting", "intent-head", "proof", "commit", "outcome-head", "settled"} {
		t.Run(stage, func(t *testing.T) {
			path := servicePath(t)
			crashServiceChild(t, path, "interruption-with-workload")
			crashServiceChild(t, path, "boot-"+stage)
			if stage == "waiting" {
				// A second interruption during the classified wait still
				// leaves the old primary and settled authority intact.
				crashServiceChild(t, path, "boot-waiting")
			}
			f := serviceClock()
			b := bootFixture(f, sqliteLocal(12, 15))
			switch stage {
			case "intent-head", "outcome-head":
				assertEvidenceOpenDenied(t, path)
				raw := rawServiceDB(t, path)
				want := syntheticBootID
				if stage == "outcome-head" {
					want = secondBootID
				}
				var stored string
				if err := raw.QueryRow(`SELECT e.boot_id FROM clock_state s JOIN clock_events e ON e.id=s.event_id`).Scan(&stored); err != nil || stored != want {
					t.Fatalf("baseline at %s = %q, %v; want %q", stage, stored, err, want)
				}
			case "waiting", "settled":
				s := bootAttempt(t, path, f, b, noExternalFixtureWorkload, nil)
				checkBootBaseline(t, s, secondBootID, 2)
				assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE member='interrupted' AND kind='forfeited'", 1)
			default:
				s := bootAttempt(t, path, f, b, rejectUnexpectedVerifier(t), ErrServiceLocked)
				assertSafety(t, s, safetyFaulted)
				checkBootBaseline(t, s, syntheticBootID, 1)
				if readServiceEvidence(t, s).BlockedBy.Sequence == 0 {
					t.Fatal("unresolved initialization lost")
				}
			}
		})
	}
}

func runBootCrashChild(t *testing.T, path, mode string, waitForKill func()) {
	f := serviceClock()
	b := bootFixture(f, sqliteLocal(12, 15))
	s, err := prepareService(path, sqlitePolicy(t, "America/New_York"), f, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	attempt := &bootRecovery{sync: b, target: b.boot, reference: &b.ref}
	if mode == "boot-waiting" {
		attempt.reference = nil
		if err := s.startRecoveryAttempt(ctx, noExternalFixtureWorkload, attempt); err != errBootTimePending {
			t.Fatalf("classified wait = %v", err)
		}
		checkBootBaseline(t, s, syntheticBootID, 1)
		if record := readServiceEvidence(t, s); record.State != evidenceSettled || record.BlockedBy.Sequence != 0 {
			t.Fatalf("wait carried ambiguous evidence: %+v", record)
		}
		waitForKill()
		return
	}
	checkLocked := func() {
		if s.State() != ServiceLocked {
			t.Fatalf("authorization enabled before recovery completed: %s", s.State())
		}
	}
	heads := 0
	replace := s.evidence.replaceFile
	s.evidence.replaceFile = func(name string, data []byte) error {
		if name != s.evidence.base+evidenceHeadSuffix {
			return replace(name, data)
		}
		heads++
		if mode == "boot-intent-head" && heads == 1 || mode == "boot-outcome-head" && heads == 2 {
			checkLocked()
			waitForKill()
		}
		err := replace(name, data)
		if err == nil && mode == "boot-settled" && heads == 2 {
			checkLocked()
			waitForKill()
		}
		return err
	}
	proofComplete := false
	if mode == "boot-commit" {
		serviceCommitHook(t, s, func() int {
			if proofComplete {
				checkLocked()
				waitForKill()
				return 1
			}
			return 0
		})
	}
	proof := fixtureInterruptionVerifier(func(context.Context, InterruptedService) error {
		checkLocked()
		proofComplete = true
		if mode == "boot-proof" {
			waitForKill()
		}
		return nil
	})
	t.Fatalf("continued past boot crash point %s: %v", mode, s.startRecoveryAttempt(ctx, proof, attempt))
}
