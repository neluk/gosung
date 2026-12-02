package lifecycle

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

func runIntegratedRedemptionChild(t *testing.T, path string, wait func()) {
	s := readyService(t, path, serviceClock())
	id := serviceIssue(t, s, "uncertain")
	s.store.sqlite.commit = func(tx *sql.Tx) error {
		if err := tx.Commit(); err != nil {
			return err
		}
		if s.store.sqlite.trackRedemption && s.store.sqlite.redemption.Member == id.Member {
			return sqlite3.Error{Code: sqlite3.ErrIoErr}
		}
		return nil
	}
	if status, err := s.Redeem(id, id.Member, id.Resource); status != (Status{}) || !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("ambiguous redemption exposed a result: %+v, %v", status, err)
	}
	record := readServiceEvidence(t, s)
	if record.State != evidenceSettled || record.Fence.Member != id.Member {
		t.Fatalf("scoped outcome was not durable: %+v", record)
	}
	wait()
}

func TestIntegratedRecoveryUncertainRedemptionAfterCorruptionAndMidnight(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	crashServiceChild(t, path, "integrated-redemption")
	// Destroy the synthetic primary after the scoped outcome settled and
	// the process died. Startup must reconcile from the protected copy.
	damage := bytes.Repeat([]byte{0x53}, 4096)
	writeFixture(t, path, damage)
	b := bootFixture(f, sqliteLocal(0, 10).AddDate(0, 0, 1))
	s := bootAttempt(t, path, f, b, nil, nil)
	if got := readFixture(t, path+".recovery-damaged"); !bytes.Equal(got, damage) {
		t.Fatal("corrupt primary was not retained")
	}
	p := sqlitePolicy(t, "America/New_York")
	previousDay, err := p.CalendarDay(sqliteLocal(12, 0))
	if err != nil {
		t.Fatal(err)
	}
	previous := GrantID{Member: "uncertain", Resource: sqliteResource, Day: previousDay}
	var day string
	err = s.store.sqlite.db.QueryRow("SELECT reward_day FROM consumption_fences WHERE member=?", previous.Member).Scan(&day)
	if want := rewardDay(memberDay{day: previousDay}); err != nil || day != want {
		t.Fatalf("fence moved from the old date: %q, %v, want %q", day, err, want)
	}
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE kind='redeemed'", 0)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM grants", 1)
	if _, err := s.Redeem(previous, previous.Member, previous.Resource); !errors.Is(err, ErrDenied) {
		t.Fatalf("old uncertain reward reopened: %v", err)
	}
	next := serviceIssue(t, s, previous.Member)
	if next.Day == previousDay {
		t.Fatal("a new explicit grant reused the old daily key")
	}
	checkBootBaseline(t, s, secondBootID, 2)
}

func TestIntegratedRecoveryKeepsClockFaultAcrossBootAndRepeatedLoss(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	crashServiceChild(t, path, "fault-write")
	removeFixturePrimary(t, path)
	b := bootFixture(f, sqliteLocal(12, 15))
	b.query = func() error {
		t.Error("requested synchronization before validating fault provenance")
		return nil
	}
	p := sqlitePolicy(t, "America/New_York")
	evidence := readFixture(t, path+evidenceSuffix)
	head := readFixture(t, path+evidenceHeadSuffix)
	for attempt := 0; attempt < 2; attempt++ {
		s, err := OpenServiceWithBootRecovery(context.Background(), path, p, f, b, rejectUnexpectedVerifier(t))
		if s != nil || !errors.Is(err, errSecurityEvidence) {
			t.Fatalf("attempt %d treated a known fault as recoverable: %p, %v", attempt, s, err)
		}
		if !bytes.Equal(readFixture(t, path+evidenceSuffix), evidence) ||
			!bytes.Equal(readFixture(t, path+evidenceHeadSuffix), head) {
			t.Fatalf("attempt %d altered the independent fault evidence", attempt)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("attempt %d promoted a backup: %v", attempt, err)
		}
	}
}

func TestIntegratedRecoveryRestoresThenWaitsForTimeAndStorage(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	p := sqlitePolicy(t, "America/New_York")
	old := readyService(t, path, f)
	request := leaseSession(t, old, sqliteResource)
	timing := lease.DefaultTiming()
	leaseStart := time.Now()
	permit, err := old.WatchdogLease(enrolledWatchdog, request, timing)
	if err != nil {
		t.Fatal(err)
	}
	request.Generation, request.Session = permit.Generation, permit.Session
	t.Logf("synthetic lease acquire %s", time.Since(leaseStart))
	f.advance(time.Second, time.Second)
	leaseStart = time.Now()
	if _, err := old.WatchdogLease(enrolledWatchdog, request, timing); err != nil {
		t.Fatal(err)
	}
	t.Logf("synthetic lease renewal with clock-tail write %s", time.Since(leaseStart))
	issued := serviceIssue(t, old, "unused")
	closeFixture(t, old)
	writeFixture(t, path, bytes.Repeat([]byte{0x53}, 4096))
	b := bootFixture(f, sqliteLocal(12, 15))
	f.reboot(secondBootID, time.Unix(0, 0))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	restoreStart := time.Now()
	s, err := prepareService(path, p, f, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFixture(t, s)
	t.Logf("synthetic physical-file restore through settled receipt %s", time.Since(restoreStart))
	if !readServiceEvidence(t, s).Restored {
		t.Fatal("restore was not checkpointed before waiting on time")
	}
	checkBootBaseline(t, s, syntheticBootID, 1)
	assertServiceDenied(t, s, issued)

	db, err := sql.Open("sqlite3", sqliteURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pending := make(chan struct{})
	reference := make(chan struct{})
	b.query = func() error {
		close(pending)
		select {
		case <-reference:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// Classify the time wait before taking the external SQLite lock in the
	// retry. Test the same loop entry used by OpenServiceWithBootRecovery.
	ready := make(chan error, 1)
	proof := fixtureInterruptionVerifier(func(_ context.Context, prior InterruptedService) error {
		if prior.BootID != syntheticBootID || prior.Epoch == "" {
			return errors.New("recovered verifier scope lost the previous epoch")
		}
		assertServiceDenied(t, s, issued)
		return nil // No fixture permit reached an external workload.
	})
	waitStart := time.Now()
	go func() { ready <- s.startBootRecovery(ctx, b, proof) }()
	select {
	case <-pending:
	case err := <-ready:
		t.Fatalf("recovery returned before trusted time: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	assertServiceDenied(t, s, issued)
	checkBootBaseline(t, s, syntheticBootID, 1)
	blocker, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	f.reboot(secondBootID, b.ref.Wall)
	close(reference)
	if other, err := OpenServiceWithBootRecovery(ctx, path, p, f, b, proof); other != nil ||
		!errors.Is(err, ErrServiceOwnership) {
		t.Fatalf("competing recovery acquired storage authority: %p, %v", other, err)
	}
	if _, err := s.WatchdogLease(enrolledWatchdog, request, timing); !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("lease issued before storage became available: %v", err)
	}
	select {
	case err := <-ready:
		t.Fatalf("recovery returned with stale authority while storage was busy: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ready:
		if err != nil || s.State() != ServiceReady {
			t.Fatalf("combined recovery = %s, %v", s.State(), err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Logf("synthetic recovery readiness including imposed time and writer waits %s", time.Since(waitStart))
	checkBootBaseline(t, s, secondBootID, 2)
	assertForfeitureAndLeaseDenial(t, s, issued, request, permit)
	closeFixture(t, s)

	// Another ordinary interruption on the new boot must preserve the
	// forfeiture and its original deadline without duplicating the audit.
	s = openInterruption(t, path, f, proofAfterRestart(secondBootID), nil)
	assertForfeitureAndLeaseDenial(t, s, issued, request, permit)
	serviceRedeem(t, s, issued)
}

func proofAfterRestart(boot string) InterruptionVerifier {
	return fixtureInterruptionVerifier(func(_ context.Context, prior InterruptedService) error {
		if prior.BootID != boot {
			return clock.ErrInvalidBootID
		}
		return nil
	})
}

func assertForfeitureAndLeaseDenial(t *testing.T, s *Service, issued GrantID, old lease.Request, permit lease.Grant) {
	t.Helper()
	timing := lease.DefaultTiming()
	previous := GrantID{Member: old.Scope.Member, Resource: old.Scope.Resource, Day: issued.Day}
	assertForfeited(t, s.store, previous, Status{Grant: GrantRedeemed, Session: SessionActive,
		RedeemedAt: sqliteLocal(12, 0), Deadline: permit.WallEnd})
	var deadline time.Duration
	if err := s.store.sqlite.db.QueryRow("SELECT boot_deadline FROM grants WHERE member=? AND reward_day=?",
		previous.Member, rewardDay(memberDay{day: previous.Day})).Scan(&deadline); err != nil || deadline != permit.SessionEnd {
		t.Fatalf("persisted elapsed deadline changed: %v, %v", deadline, err)
	}
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE kind='forfeited'", 1)
	if _, err := s.IssueEligible(previous.Member, "other"); !errors.Is(err, ErrDenied) {
		t.Fatalf("consumed key was reissued: %v", err)
	}
	if _, err := s.WatchdogLease(enrolledWatchdog, old, timing); !errors.Is(err, ErrDenied) {
		t.Fatalf("old generation renewal = %v", err)
	}
	old.Generation, old.Session = "", ""
	if _, err := s.WatchdogLease(enrolledWatchdog, old, timing); !errors.Is(err, ErrDenied) {
		t.Fatalf("fresh acquisition for forfeited reward = %v", err)
	}
}
