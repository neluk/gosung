package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"

	"gosung/internal/lease"
	"gosung/internal/policy"
)

func removeFixturePrimary(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func closeFixture(t *testing.T, s *Service) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStorageRecoveryCopyRotation(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	first := s.evidence.current.Copy
	start := time.Now()
	issued := serviceIssue(t, s, "issued")
	second := s.evidence.current.Copy
	if first.Slot == second.Slot || first.Generation >= second.Generation || first.Digest == second.Digest {
		t.Fatalf("copy did not rotate: %+v / %+v", first, second)
	}
	firstPath := recoverySlot(path, first.Slot)
	size := len(readFixture(t, firstPath))
	digest, err := s.evidence.digestRecoveryFile(filepath.Base(firstPath), io.Discard, false)
	if err != nil || digest != first.Digest || size > recoveryCopyLimit {
		t.Fatalf("previous copy was not preserved: size %d, digest %q, %v", size, digest, err)
	}
	t.Logf("synthetic one-grant checkpoint took %s; preceding empty SQLite copy %d bytes", time.Since(start), size)
	f.advance(time.Minute, time.Minute)
	if _, err := s.Status(issued, issued.Member, issued.Resource); err != nil {
		t.Fatal(err)
	}
	clockOnly := s.evidence.current.Copy
	if clockOnly.Slot != second.Slot || clockOnly.Generation != second.Generation || clockOnly.Digest != second.Digest ||
		clockOnly.Clock == second.Clock || clockOnly.Primary == second.Primary {
		t.Fatalf("clock-only sample did not use the protected tail: %+v / %+v", second, clockOnly)
	}
	serviceRedeem(t, s, issued)
	third := s.evidence.current.Copy
	if third.Slot != first.Slot || third.Generation <= second.Generation || third.Digest == first.Digest {
		t.Fatalf("second rotation did not reuse earlier slot: %+v", third)
	}
	matches, err := filepath.Glob(path + ".recovery-[12]")
	if err != nil || len(matches) != 2 {
		t.Fatalf("recovery slots = %v, %v", matches, err)
	}
}

func TestStorageRecoveryRestoresAuthoritativeHistory(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt", "clean", "cross-boot cutoff", "cross-boot midnight"} {
		t.Run(mode, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			request := leaseSession(t, old, "desk")
			permit, err := old.WatchdogLease(enrolledWatchdog, request, lease.DefaultTiming())
			if err != nil {
				t.Fatal(err)
			}
			request.Generation, request.Session = permit.Generation, permit.Session
			active := serviceIssue(t, old, "active")
			original := serviceRedeem(t, old, active)
			finished := serviceIssue(t, old, "finished")
			finishedOriginal := serviceRedeem(t, old, finished)
			if _, err := old.Terminate(finished, finished.Member, finished.Resource); err != nil {
				t.Fatal(err)
			}
			unused := serviceIssue(t, old, "unused")
			f.advance(time.Minute, time.Minute)
			if _, err := old.Status(unused, unused.Member, unused.Resource); err != nil {
				t.Fatal(err)
			}
			if mode == "clean" {
				if err := old.Shutdown(context.Background(), syntheticQuiesced); err != nil {
					t.Fatal(err)
				}
			} else {
				closeFixture(t, old)
			}
			bad := []byte("damaged disposable SQLite fixture")
			if mode == "corrupt" {
				writeFixture(t, path, bad)
			} else {
				removeFixturePrimary(t, path)
			}

			p := sqlitePolicy(t, "America/New_York")
			s, err := prepareService(path, p, f, false)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFixture(t, s)
			assertServiceDenied(t, s, unused)
			assertClockSQLCount(t, s.store, "SELECT count(*) FROM storage_recovery_events", 1)
			if mode == "corrupt" && string(readFixture(t, path+".recovery-damaged")) != string(bad) {
				t.Fatal("damaged primary was not retained")
			}
			if s.evidence.current.Copy.Clock.Last != sqliteLocal(12, 1).UTC().Format(time.RFC3339Nano) {
				t.Fatal("historical clock tail was lost")
			}
			checked := false
			verify := fixtureInterruptionVerifier(func(_ context.Context, previous InterruptedService) error {
				checked = true
				assertServiceDenied(t, s, unused)
				if previous.Epoch == "" || previous.BootID != syntheticBootID {
					t.Errorf("old workload scope = %+v", previous)
				}
				return nil // These fixture rewards were never sent to an external workload.
			})
			var b *bootRecovery
			if mode == "cross-boot cutoff" || mode == "cross-boot midnight" {
				wall := sqliteLocal(19, 10)
				if mode == "cross-boot midnight" {
					wall = sqliteLocal(12, 10).AddDate(0, 0, 1)
				}
				sync := bootFixture(f, wall)
				b = &bootRecovery{sync: sync, target: sync.boot, reference: &sync.ref}
			}
			if err := s.startRecoveryAttempt(context.Background(), verify, b); err != nil || !checked || s.State() != ServiceReady {
				t.Fatalf("automatic recovery = %s, verified %v, %v", s.State(), checked, err)
			}
			assertSafety(t, s, safetyRunning)
			assertForfeited(t, s.store, active, original)
			assertForfeited(t, s.store, finished, finishedOriginal)
			if s.Admit(active, active.Member, active.Resource) {
				t.Fatal("restored active reward admitted")
			}
			if _, err := s.WatchdogLease(enrolledWatchdog, request, lease.DefaultTiming()); !errors.Is(err, ErrDenied) {
				t.Fatalf("restored early service lease could renew: %v", err)
			}
			request.Generation, request.Session = "", ""
			if _, err := s.WatchdogLease(enrolledWatchdog, request, lease.DefaultTiming()); !errors.Is(err, ErrDenied) {
				t.Fatalf("restored old session could acquire a new lease: %v", err)
			}
			if mode == "cross-boot cutoff" || mode == "cross-boot midnight" {
				if _, err := s.Redeem(unused, unused.Member, unused.Resource); !errors.Is(err, ErrDenied) && !errors.Is(err, policy.ErrCutoffReached) {
					t.Fatalf("expired eligibility = %v", err)
				}
			} else {
				if _, err := s.IssueEligible(active.Member, "other"); !errors.Is(err, ErrDenied) {
					t.Fatalf("lost daily consumption: %v", err)
				}
				serviceRedeem(t, s, unused)
			}
		})
	}
}

func TestStorageRecoveryRejectsInsufficientAuthority(t *testing.T) {
	for _, mode := range []string{"no evidence", "bad head", "wrong policy", "schema", "damaged copy", "oversized copy",
		"stale issued", "stale active", "stale primary", "fault", "unresolved", "no workload proof"} {
		t.Run(mode, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			id := serviceIssue(t, old, "member")
			issued := readFixture(t, recoverySlot(path, old.evidence.current.Copy.Slot))
			issuedPrimary := readFixture(t, path)
			serviceRedeem(t, old, id)
			active := readFixture(t, recoverySlot(path, old.evidence.current.Copy.Slot))
			if _, err := old.Terminate(id, id.Member, id.Resource); err != nil {
				t.Fatal(err)
			}
			latest := recoverySlot(path, old.evidence.current.Copy.Slot)
			if mode == "fault" {
				f.advance(time.Minute, time.Minute+3*time.Second)
				if _, err := old.IssueEligible("new", sqliteResource); !errors.Is(err, ErrClockFault) {
					t.Fatal(err)
				}
			} else if mode == "unresolved" {
				if err := old.evidence.begin("authorize"); err != nil {
					t.Fatal(err)
				}
			}
			closeFixture(t, old)
			if mode == "schema" {
				db := rawServiceDB(t, path)
				if _, err := db.Exec("PRAGMA user_version=99"); err != nil {
					t.Fatal(err)
				}
			} else if mode == "stale primary" {
				writeFixture(t, path, issuedPrimary)
			} else {
				removeFixturePrimary(t, path)
			}
			p := sqlitePolicy(t, "America/New_York")
			switch mode {
			case "no evidence":
				removeFixturePrimary(t, path+evidenceSuffix)
				removeFixturePrimary(t, path+evidenceHeadSuffix)
			case "bad head":
				writeFixture(t, path+evidenceHeadSuffix, []byte("malformed head"))
			case "wrong policy":
				p = sqlitePolicy(t, "UTC")
			case "damaged copy":
				writeFixture(t, latest, []byte("damaged recovery copy"))
			case "oversized copy":
				if err := os.Truncate(latest, recoveryCopyLimit+1); err != nil {
					t.Fatal(err)
				}
			case "stale issued":
				writeFixture(t, latest, issued)
			case "stale active":
				writeFixture(t, latest, active)
			}
			s, err := OpenServiceWithRecovery(context.Background(), path, p, f, nil)
			if s != nil {
				defer closeFixture(t, s)
				assertServiceDenied(t, s, id)
			}
			if err == nil || s != nil && s.State() == ServiceReady {
				t.Fatalf("unsafe recovery = %p, %v", s, err)
			}
		})
	}
}

func TestStorageRecoveryFencesAnUncertainRedemption(t *testing.T) {
	for _, commitWon := range []bool{true, false} {
		name := "rolled back"
		if commitWon {
			name = "committed"
		}
		t.Run(name, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			id := serviceIssue(t, old, "member")
			unused := serviceIssue(t, old, "other")
			old.store.sqlite.commit = func(tx *sql.Tx) error {
				if old.store.sqlite.redemption.Member != "" && old.store.sqlite.trackRedemption {
					if commitWon {
						if err := tx.Commit(); err != nil {
							return err
						}
					}
					return sqlite3.Error{Code: sqlite3.ErrIoErr}
				}
				return tx.Commit()
			}
			if result, err := old.Redeem(id, id.Member, id.Resource); result != (Status{}) || !errors.Is(err, ErrServiceLocked) {
				t.Fatalf("uncertain commit escaped: %+v, %v", result, err)
			}
			select {
			case <-old.StorageReopen():
			default:
				t.Fatal("no recovery notification")
			}
			if err := old.Recover(); !errors.Is(err, ErrServiceLocked) {
				t.Fatalf("trusted IPC could bypass unapplied fence: %v", err)
			}
			closeFixture(t, old)
			s := openTestService(t, path, f, false, nil)
			assertClockSQLCount(t, s.store, "SELECT count(*) FROM consumption_fences", 1)
			assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE kind='redeemed'", 0)
			if _, err := s.Redeem(id, id.Member, id.Resource); !errors.Is(err, ErrDenied) {
				t.Fatalf("uncertain redemption was restored: %v", err)
			}
			if _, err := s.IssueEligible(id.Member, "other-resource"); !errors.Is(err, ErrDenied) {
				t.Fatalf("fence failed across resources: %v", err)
			}
			if _, err := s.Inspect(id, id.Member, id.Resource); !errors.Is(err, ErrDenied) {
				t.Fatalf("diagnostics showed a fenced grant available: %v", err)
			}
			serviceRedeem(t, s, unused)
			closeFixture(t, s)
			removeFixturePrimary(t, path)
			s, err := OpenServiceWithRecovery(context.Background(), path, sqlitePolicy(t, "America/New_York"), f,
				fixtureInterruptionVerifier(func(context.Context, InterruptedService) error { return nil }))
			if err != nil {
				t.Fatal(err)
			}
			defer closeFixture(t, s)
			if _, err := s.IssueEligible(id.Member, id.Resource); !errors.Is(err, ErrDenied) {
				t.Fatalf("second restore erased fence: %v", err)
			}
			f.advance(24*time.Hour, 24*time.Hour)
			newID := serviceIssue(t, s, id.Member)
			if newID.Day == id.Day {
				t.Fatal("next-day issuance reused the fenced key")
			}
		})
	}
}

func TestStorageRecoveryMigratesVerifiedV4Predecessor(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	unused := serviceIssue(t, old, "unused")
	if err := old.evidence.begin("registry"); err != nil {
		t.Fatal(err)
	}
	if _, err := old.store.sqlite.db.Exec(`DROP TABLE consumption_fences; DROP TABLE storage_recovery_events;
		PRAGMA user_version = 4`); err != nil {
		t.Fatal(err)
	}
	var err error
	old.evidence.primary, err = old.primaryReceipt()
	if err != nil {
		t.Fatal(err)
	}
	old.evidence.copy = recoveryCopy{}
	if err := old.evidence.settle(false); err != nil {
		t.Fatal(err)
	}
	closeFixture(t, old)
	s := openTestService(t, path, f, false, nil)
	if s.evidence.current.Copy.Slot == 0 {
		t.Fatal("migration did not establish a fresh recovery copy")
	}
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM storage_recovery_events", 0)
	serviceRedeem(t, s, unused)
}

func TestStorageRecoveryRetriesTransientSQLiteBegin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retry.sqlite")
	q := "file:" + path + "?_busy_timeout=0&_txlock=immediate"
	a, err := sql.Open("sqlite3", q)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := sql.Open("sqlite3", q)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	holder, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	attempts := 0
	tx, err := retrySQLite(func() (*sql.Tx, error) {
		attempts++
		tx, err := b.Begin()
		if attempts == 1 {
			if err := holder.Rollback(); err != nil {
				t.Fatal(err)
			}
		}
		return tx, err
	})
	if err != nil || attempts != 2 {
		t.Fatalf("transient lock = %v, attempts %d", err, attempts)
	}
	defer tx.Rollback()
	attempts = 0
	_, err = retrySQLite(func() (int, error) {
		attempts++
		return 0, sqlite3.Error{Code: sqlite3.ErrLocked}
	})
	if err == nil || attempts != 3 {
		t.Fatalf("busy retry was not bounded: %d, %v", attempts, err)
	}
}

func TestStorageRecoveryKeepsNewerLockdownAfterPrimaryLoss(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	p := sqlitePolicy(t, "America/New_York")
	s := readyService(t, path, f)
	serviceRedeem(t, s, serviceIssue(t, s, "active"))
	closeFixture(t, s)
	s = openTestService(t, path, f, false, ErrServiceLocked)
	assertSafety(t, s, safetyFaulted)
	if s.evidence.current.canRestore() {
		t.Fatal("healthy image still eligible after newer safety fault")
	}
	closeFixture(t, s)
	removeFixturePrimary(t, path)
	s, err := OpenServiceWithRecovery(context.Background(), path, p, f, rejectUnexpectedVerifier(t))
	if s != nil || err == nil {
		t.Fatalf("older image erased a newer lockdown: %p, %v", s, err)
	}
}

func TestStorageRecoveryKeepsFaultEvidenceAfterFailedCommitAndSIGKILL(t *testing.T) {
	path := servicePath(t)
	crashServiceChild(t, path, "fault-write")
	removeFixturePrimary(t, path)
	s, err := OpenServiceWithRecovery(context.Background(), path, sqlitePolicy(t, "America/New_York"),
		serviceClock(), rejectUnexpectedVerifier(t))
	if s != nil || err == nil {
		t.Fatalf("older image erased a newer clock fault: %p, %v", s, err)
	}
	owner, err := acquireServiceOwnership(path)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.close()
	e := &securityEvidence{base: filepath.Base(path), owner: owner}
	record, _, err := e.read()
	if err != nil || record.State != evidenceFaulted || record.Reason != "clock:"+string(faultDrift) {
		t.Fatalf("independent clock fault was not retained: %+v, %v", record, err)
	}
}

func TestStorageRecoveryBackupSIGKILL(t *testing.T) {
	for _, mode := range []string{"storage-building-copy", "storage-published-copy", "storage-settled-copy"} {
		t.Run(mode, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			// Leave CLEAN so that the child can enter READY without a fixture verifier.
			if err := old.Shutdown(context.Background(), syntheticQuiesced); err != nil {
				t.Fatal(err)
			}
			crashServiceChild(t, path, mode)
			if mode == "storage-settled-copy" {
				removeFixturePrimary(t, path)
				s := openTestService(t, path, f, false, nil)
				assertClockSQLCount(t, s.store, "SELECT count(*) FROM grants WHERE member='new'", 1)
				return
			}
			owner, err := acquireServiceOwnership(path)
			if err != nil {
				t.Fatal(err)
			}
			e := &securityEvidence{base: filepath.Base(path), owner: owner}
			record, _, err := e.read()
			if err != nil || record.State != evidencePending || record.Copy.Slot == 0 {
				t.Fatalf("expected prior reference in pending record: %+v, %v", record, err)
			}
			prior := recoverySlot(e.base, record.Copy.Slot)
			digest, err := e.digestRecoveryFile(prior, io.Discard, false)
			if err != nil || digest != record.Copy.Digest {
				t.Fatalf("prior reference lost during backup: %s, %v", digest, err)
			}
			if err := owner.close(); err != nil {
				t.Fatal(err)
			}
			removeFixturePrimary(t, path)
			if s, err := openService(path, sqlitePolicy(t, "America/New_York"), f, false); s != nil || err == nil {
				if s != nil {
					closeFixture(t, s)
				}
				t.Fatalf("unsettled backup thawed after SIGKILL: %p, %v", s, err)
			}
		})
	}
}

func runStorageCrashChild(t *testing.T, path, mode string, wait func()) {
	f := serviceClock()
	p := sqlitePolicy(t, "America/New_York")
	switch mode {
	case "storage-building-copy", "storage-published-copy", "storage-settled-copy":
		s := openTestService(t, path, f, false, nil)
		replace := s.evidence.replaceFile
		count := 0
		s.evidence.replaceFile = func(name string, data []byte) error {
			if name == s.evidence.base+evidenceHeadSuffix {
				count++
			}
			if name == s.evidence.base+evidenceSuffix && count == 1 && mode == "storage-published-copy" {
				wait()
			}
			return replace(name, data)
		}
		if mode == "storage-building-copy" {
			s.evidence.backup = func(db *sql.DB, stage string) error {
				if err := sqliteBackup(db, stage); err != nil {
					return err
				}
				wait()
				return nil
			}
		}
		if _, err := s.IssueEligible("new", sqliteResource); err != nil {
			t.Fatal(err)
		}
		if mode == "storage-settled-copy" {
			wait()
		}
	case "storage-restore-promoted", "storage-restore-committed", "storage-restore-settled":
		owner, err := acquireServiceOwnership(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = owner.close() })
		identity, err := p.StorageIdentity()
		if err != nil {
			t.Fatal(err)
		}
		e, err := openSecurityEvidence(owner, path, identity)
		if err != nil {
			t.Fatal(err)
		}
		old := e.current
		if err := e.begin("open"); err != nil {
			t.Fatal(err)
		}
		if mode == "storage-restore-promoted" {
			e.move = func(from, to string) error {
				err := e.renameRecoveryFile(from, to)
				if err == nil && to == e.base {
					wait()
				}
				return err
			}
		}
		store, err := e.restorePrimary(path, old, p, f)
		if err != nil {
			t.Fatal(err)
		}
		if mode == "storage-restore-committed" {
			wait()
		}
		s := &Service{store: store, owner: owner, evidence: e}
		if err := s.completeRestore(); err != nil {
			t.Fatal(err)
		}
		if err := e.settle(false); err != nil {
			t.Fatal(err)
		}
		wait()
	default:
		t.Fatalf("unknown storage child mode %q", mode)
	}
}

func TestStorageRecoveryPromotionSIGKILL(t *testing.T) {
	for _, mode := range []string{"storage-restore-promoted", "storage-restore-committed", "storage-restore-settled"} {
		t.Run(mode, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			old := readyService(t, path, f)
			unused := serviceIssue(t, old, "unused")
			closeFixture(t, old)
			removeFixturePrimary(t, path)
			crashServiceChild(t, path, mode)
			if mode != "storage-restore-settled" {
				s := openTestService(t, path, f, false, ErrServiceLocked)
				assertServiceDenied(t, s, unused)
				return
			}
			for i := 0; i < 2; i++ {
				s := openTestService(t, path, f, false, nil)
				assertClockSQLCount(t, s.store, "SELECT count(*) FROM storage_recovery_events", i+1)
				closeFixture(t, s)
				if i == 0 {
					removeFixturePrimary(t, path)
				}
			}
		})
	}
}
