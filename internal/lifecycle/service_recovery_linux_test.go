package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

type fixtureInterruptionVerifier func(context.Context, InterruptedService) error

func (v fixtureInterruptionVerifier) VerifyQuiescence(ctx context.Context, previous InterruptedService) error {
	return v(ctx, previous)
}

// This proof is only used for fixtures that have no external publisher.
var noExternalFixtureWorkload = fixtureInterruptionVerifier(func(context.Context, InterruptedService) error { return nil })

func openInterruption(t *testing.T, path string, source clock.Source, verifier InterruptionVerifier, want error) *Service {
	t.Helper()
	s, err := OpenServiceWithRecovery(context.Background(), path, sqlitePolicy(t, "America/New_York"), source, verifier)
	if s != nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	if s == nil || !errors.Is(err, want) {
		t.Fatalf("open interruption = %p, %v; want handle and %v", s, err, want)
	}
	if want == nil && s.State() != ServiceReady || want != nil && s.State() != ServiceLocked {
		t.Fatalf("open interruption state = %s, error = %v", s.State(), err)
	}
	return s
}

func TestInterruptionRecoveryAcrossSuccessiveProcessLosses(t *testing.T) {
	path := servicePath(t)
	crashServiceChild(t, path, "interruption-no-exposure")
	s := openInterruption(t, path, serviceClock(), nil, nil)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyRecovered)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM admin_events", 0)
	issued := serviceIssue(t, s, "unused")
	if got, err := s.Status(issued, issued.Member, issued.Resource); err != nil || got.Grant != GrantIssued {
		t.Fatalf("unredeemed grant = %+v, %v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	crashServiceChild(t, path, "interruption-no-exposure-repeat")
	s = openInterruption(t, path, serviceClock(), nil, nil)
	assertSafety(t, s, safetyRunning)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyRecovered, safetyRecovered, safetyRecovered)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM admin_events", 0)
	serviceRedeem(t, s, issued)
}

func TestInterruptionRecoveryPreservesRewardHistory(t *testing.T) {
	path := servicePath(t)
	crashServiceChild(t, path, "interruption-with-workload")
	previous := readInterruptedEvidence(t, path)
	seen := false
	f := serviceClock()
	s := openInterruption(t, path, f, fixtureInterruptionVerifier(func(ctx context.Context, scope InterruptedService) error {
		seen = true
		if _, ok := ctx.Deadline(); !ok || scope.Installation != previous.Installation ||
			scope.Epoch != previous.AuthorityEpoch || scope.SafetyEvent != previous.Checkpoint.Event ||
			scope.BootID != previous.Checkpoint.Boot {
			t.Errorf("quiescence challenge = %+v, evidence = %+v", scope, previous)
		}
		return nil // Fixture lease has no external gate or workload.
	}), nil)
	if !seen {
		t.Fatal("registered workload bypassed verification")
	}
	at := sqliteLocal(12, 0)
	day, err := s.store.policy.CalendarDay(at)
	if err != nil {
		t.Fatal(err)
	}
	active := GrantID{Member: "interrupted", Resource: sqliteResource, Day: day}
	terminal := GrantID{Member: "terminal", Resource: sqliteResource, Day: day}
	unused := GrantID{Member: "unused", Resource: sqliteResource, Day: day}
	original := Status{Grant: GrantRedeemed, Session: SessionActive, RedeemedAt: at, Deadline: at.Add(30 * time.Minute)}
	assertForfeited(t, s.store, active, original)
	got, err := s.Inspect(terminal, terminal.Member, terminal.Resource)
	if err != nil || got.Session != SessionForfeited || !got.Deadline.Equal(original.Deadline) {
		t.Fatalf("terminal record changed: %+v, %v", got, err)
	}
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE kind = 'forfeited'", 2)
	if s.Admit(active, active.Member, active.Resource) {
		t.Fatal("interrupted reward admitted")
	}
	if _, err := s.IssueEligible(active.Member, "other-resource"); !errors.Is(err, ErrDenied) {
		t.Fatalf("interruption reset consumption across resources: %v", err)
	}
	if got, err := s.InspectResource(sqliteResource); err != nil || got.WatchdogUID != enrolledWatchdog {
		t.Fatalf("resource enrollment changed: %+v, %v", got, err)
	}
	serviceRedeem(t, s, unused)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyRecovered)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM admin_events WHERE kind = 'recovered'", 0)
}

func TestInterruptionRecoveryLeaseNeedsIndependentProof(t *testing.T) {
	for _, proof := range []string{"outstanding", "elapsed but workload unverified", "verified"} {
		t.Run(proof, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			request := leaseSession(t, old, sqliteResource)
			timing := lease.DefaultTiming()
			original, err := old.WatchdogLease(enrolledWatchdog, request, timing)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := f.Observe()
			permit, err := lease.Accept(request, original, enrolledWatchdog, before, before)
			if err != nil {
				t.Fatal(err)
			}
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			if proof == "elapsed but workload unverified" {
				f.advance(lease.MaxDuration, lease.MaxDuration)
			}
			expected := error(ErrQuiescence)
			verifier := fixtureInterruptionVerifier(func(context.Context, InterruptedService) error {
				sample, _ := f.Observe()
				if permit.Live(request.Scope, enrolledWatchdog, sample) != (proof != "elapsed but workload unverified") {
					t.Error("unexpected old permit lifetime")
				}
				if proof == "verified" {
					return nil // No external publisher in this fixture.
				}
				return errors.New("independent workload invalidation unconfirmed")
			})
			if proof == "verified" {
				expected = nil
			}
			s := openInterruption(t, path, f, verifier, expected)
			request.Generation, request.Session = original.Generation, original.Session
			request.Nonce = lease.NewToken()
			_, err = s.WatchdogLease(enrolledWatchdog, request, timing)
			if proof != "verified" {
				if !errors.Is(err, ErrServiceLocked) {
					t.Fatalf("unconfirmed prior workload enabled lease: %v", err)
				}
				assertSafety(t, s, safetyFaulted)
				return
			}
			if !errors.Is(err, ErrDenied) || s.generation == original.Generation {
				t.Fatalf("old renewal accepted after verified recovery: %v", err)
			}
			request.Generation, request.Session = "", ""
			if _, err := s.WatchdogLease(enrolledWatchdog, request, timing); !errors.Is(err, ErrDenied) {
				t.Fatalf("fresh acquire revived interrupted redemption: %v", err)
			}
			f.advance(lease.MaxDuration, lease.MaxDuration)
			sample, _ := f.Observe()
			if permit.Live(request.Scope, enrolledWatchdog, sample) {
				t.Fatal("old lease outlived its immutable elapsed deadline")
			}
			request.Nonce = lease.NewToken()
			if _, err := lease.Accept(request, original, enrolledWatchdog, sample, sample); !errors.Is(err, lease.ErrInvalid) {
				t.Fatalf("stale reply accepted for a new request: %v", err)
			}
		})
	}
}

func rejectUnexpectedVerifier(t *testing.T) fixtureInterruptionVerifier {
	t.Helper()
	return func(context.Context, InterruptedService) error {
		t.Error("untrusted predecessor reached workload verification")
		return errors.New("unexpected verification")
	}
}

func TestInterruptionRecoveryPreservesPhase1BFaultLocks(t *testing.T) {
	for _, mode := range []string{"fault-write", "evidence-fault-write", "evidence-before-fault-write", "evidence-confirmed-fault"} {
		t.Run(mode, func(t *testing.T) {
			path := servicePath(t)
			crashServiceChild(t, path, mode)
			s := openInterruption(t, path, serviceClock(), rejectUnexpectedVerifier(t), ErrServiceLocked)
			assertSafety(t, s, safetyFaulted)
			if e := readServiceEvidence(t, s); e.BlockedBy.Sequence == 0 {
				t.Fatal("unresolved provenance erased by restart")
			}
			assertClockSQLCount(t, s.store, "SELECT count(*) FROM service_events WHERE kind = 'recovered'", 0)
		})
	}
}

func TestInterruptionRecoveryRejectsUntrustedClock(t *testing.T) {
	for _, problem := range []string{"new boot", "invalid sample", "persisted fault"} {
		t.Run(problem, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			var wantReason faultReason
			switch problem {
			case "new boot":
				f.reboot(secondBootID, sqliteLocal(12, 1))
				wantReason = faultBoot
			case "invalid sample":
				f.set(clock.Observation{}, nil)
				wantReason = faultSample
			case "persisted fault":
				f.advance(time.Minute, time.Minute+3*time.Second)
				if _, err := old.IssueEligible("fault", sqliteResource); !errors.Is(err, ErrClockFault) {
					t.Fatalf("failed to record clock fault: %v", err)
				}
				f = serviceClock()
				wantReason = faultDrift
			}
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			s := openInterruption(t, path, f, rejectUnexpectedVerifier(t), ErrClockFault)
			assertSafety(t, s, safetyFaulted)
			assertClockReason(t, s.store, wantReason, false)
			assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 1)
		})
	}
}

func TestInterruptionRecoveryRechecksClockAfterProof(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s := openInterruption(t, path, f, fixtureInterruptionVerifier(func(context.Context, InterruptedService) error {
		f.advance(time.Minute, time.Minute+3*time.Second)
		return nil
	}), ErrClockFault)
	assertSafety(t, s, safetyFaulted)
	assertClockReason(t, s.store, faultDrift, false)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM service_events WHERE kind = 'recovered'", 0)
}

func TestInterruptionRecoveryRejectsStalePairedEvidence(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	before := evidenceBytes(t, path+evidenceSuffix)
	head := evidenceBytes(t, path+evidenceHeadSuffix)
	id := serviceIssue(t, old, "issued-after-the-old-pair")
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+evidenceSuffix, before, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+evidenceHeadSuffix, head, 0600); err != nil {
		t.Fatal(err)
	}
	s := openInterruption(t, path, f, rejectUnexpectedVerifier(t), ErrStorage)
	assertSafety(t, s, safetyFaulted)
	if got, err := s.Inspect(id, id.Member, id.Resource); err != nil || got.Grant != GrantIssued {
		t.Fatalf("stale evidence changed committed eligibility: %+v, %v", got, err)
	}
}

func TestInterruptionRecoveryWaitsForTransientSQLiteWriter(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	id := serviceIssue(t, old, "unused")
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	p := sqlitePolicy(t, "America/New_York")
	s, err := prepareService(path, p, f, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db, err := sql.Open("sqlite3", sqliteURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	blocker := make(chan *sql.Tx, 1)
	done := make(chan error, 1)
	go func() {
		done <- s.startWithRecovery(context.Background(), fixtureInterruptionVerifier(func(context.Context, InterruptedService) error {
			tx, err := db.Begin()
			if err == nil {
				blocker <- tx
			}
			return err
		}))
	}()
	var tx *sql.Tx
	select {
	case tx = <-blocker:
	case err := <-done:
		t.Fatalf("did not reach busy recovery transaction: %v", err)
	}
	defer tx.Rollback()
	assertServiceDenied(t, s, id)
	if other, err := openService(path, p, f, false); other != nil || !errors.Is(err, ErrServiceOwnership) {
		t.Fatalf("competing opener during recovery = %p, %v", other, err)
	}
	trusted := make(chan error, 1)
	go func() { trusted <- s.RecoverBy(0) }()
	select {
	case err := <-done:
		t.Fatalf("recovery published a result while SQLite writer lock was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || s.State() != ServiceReady {
		t.Fatalf("recovery after transient SQLite contention = %v, %s", err, s.State())
	}
	if err := <-trusted; !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("competing trusted recovery = %v", err)
	}
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyRecovered)
}

func TestInterruptionRecoveryPublicationCrashBoundaries(t *testing.T) {
	for _, stage := range []string{"intent-head", "before-proof", "sqlite-commit", "outcome-head", "settled"} {
		t.Run(stage, func(t *testing.T) {
			path := servicePath(t)
			crashServiceChild(t, path, "interruption-with-workload")
			crashServiceChild(t, path, "interruption-recovery-"+stage)

			switch stage {
			case "intent-head", "outcome-head":
				assertEvidenceOpenDenied(t, path)
			case "settled":
				s := openInterruption(t, path, serviceClock(), noExternalFixtureWorkload, nil)
				assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyRecovered, safetyRecovered)
			default:
				s := openInterruption(t, path, serviceClock(), rejectUnexpectedVerifier(t), ErrServiceLocked)
				assertSafety(t, s, safetyFaulted)
				if readServiceEvidence(t, s).BlockedBy.Sequence == 0 {
					t.Fatal("interrupted recovery lost its pending evidence")
				}
			}
			db := rawServiceDB(t, path)
			var count int
			want := 1
			if stage == "intent-head" {
				want = 0
			}
			if err := db.QueryRow("SELECT count(*) FROM lifecycle_events WHERE member = 'interrupted' AND kind = 'forfeited'").
				Scan(&count); err != nil || count != want {
				t.Fatalf("forfeiture count = %d, %v; want %d", count, err, want)
			}
		})
	}
}

func readInterruptedEvidence(t *testing.T, path string) evidenceRecord {
	t.Helper()
	var record evidenceRecord
	if err := json.Unmarshal(evidenceBytes(t, path+evidenceSuffix), &record); err != nil || record.State != evidenceSettled {
		t.Fatalf("previous outcome = %+v, %v", record, err)
	}
	return record
}

func runInterruptionCrashChild(t *testing.T, path, mode string, waitForKill func()) {
	f := serviceClock()
	switch mode {
	case "interruption-no-exposure":
		s := readyService(t, path, f)
		serviceIssue(t, s, "unused")
		waitForKill()
		return
	case "interruption-no-exposure-repeat":
		s := openTestService(t, path, f, false, nil)
		serviceIssue(t, s, "unused")
		waitForKill()
		return
	case "interruption-with-workload":
		s := readyService(t, path, f)
		if err := s.EnrollResource(Resource{ID: sqliteResource, AdapterUID: enrolledAdapter, WatchdogUID: enrolledWatchdog}, 0); err != nil {
			t.Fatal(err)
		}
		id := serviceIssue(t, s, "interrupted")
		serviceRedeem(t, s, id)
		terminal := serviceIssue(t, s, "terminal")
		serviceRedeem(t, s, terminal)
		if _, err := s.Terminate(terminal, terminal.Member, terminal.Resource); err != nil {
			t.Fatal(err)
		}
		serviceIssue(t, s, "unused")
		request := lease.Request{Scope: lease.Scope{Member: id.Member, Resource: id.Resource, Day: rewardDay(memberDay{day: id.Day})}, Nonce: lease.NewToken()}
		if _, err := s.WatchdogLease(enrolledWatchdog, request, lease.DefaultTiming()); err != nil {
			t.Fatal(err)
		}
		waitForKill()
		return
	}

	s, err := prepareService(path, sqlitePolicy(t, "America/New_York"), f, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	heads := 0
	replace := s.evidence.replaceFile
	s.evidence.replaceFile = func(name string, data []byte) error {
		if name != s.evidence.base+evidenceHeadSuffix {
			return replace(name, data)
		}
		heads++
		if (mode == "interruption-recovery-intent-head" && heads == 1) ||
			(mode == "interruption-recovery-outcome-head" && heads == 2) {
			if s.State() != ServiceLocked {
				t.Fatalf("authorized before evidence completion: %s", s.State())
			}
			waitForKill()
		}
		err := replace(name, data)
		if err == nil && mode == "interruption-recovery-settled" && heads == 2 {
			if s.State() != ServiceLocked {
				t.Fatalf("authorized before startup completed: %s", s.State())
			}
			waitForKill()
		}
		return err
	}
	armed := false
	if mode == "interruption-recovery-sqlite-commit" {
		serviceCommitHook(t, s, func() int {
			if armed {
				waitForKill()
				return 1
			}
			return 0
		})
	}
	err = s.startWithRecovery(context.Background(), fixtureInterruptionVerifier(func(context.Context, InterruptedService) error {
		armed = true
		if mode == "interruption-recovery-before-proof" {
			waitForKill()
		}
		return nil
	}))
	t.Fatalf("continued past interruption crash point %s: %v", mode, err)
}
