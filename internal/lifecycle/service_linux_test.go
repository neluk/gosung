package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"

	"gosung/internal/clock"
)

type testQuiescer func(context.Context) error

func (q testQuiescer) Quiesce(ctx context.Context) error { return q(ctx) }

var syntheticQuiesced = testQuiescer(func(context.Context) error { return nil })

type testClockFunc func() (clock.Observation, error)

func (f testClockFunc) Observe() (clock.Observation, error) { return f() }

func servicePath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "service.sqlite")
}

func serviceClock() *fakeClock {
	return &fakeClock{sample: syntheticSample(sqliteLocal(12, 0))}
}

func openTestService(t *testing.T, path string, source clock.Source, create bool, want error) *Service {
	t.Helper()
	s, err := openService(path, sqlitePolicy(t, "America/New_York"), source, create)
	if s != nil {
		t.Cleanup(func() {
			if err := s.Close(); err != nil {
				t.Errorf("close service: %v", err)
			}
		})
	}
	if s == nil || !errors.Is(err, want) {
		t.Fatalf("open service = %p, %v; want handle and %v", s, err, want)
	}
	if (want != nil || create) && s.State() != ServiceLocked {
		t.Fatalf("service state = %s, want LOCKED", s.State())
	}
	return s
}

func readyService(t *testing.T, path string, source clock.Source) *Service {
	t.Helper()
	s := openTestService(t, path, source, true, nil)
	if err := s.Recover(); err != nil || s.State() != ServiceReady {
		t.Fatalf("initialize = %s, %v", s.State(), err)
	}
	assertSafety(t, s, safetyRunning)
	return s
}

func serviceIssue(t *testing.T, s *Service, member string) GrantID {
	t.Helper()
	id, err := s.IssueEligible(member, sqliteResource)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func serviceRedeem(t *testing.T, s *Service, id GrantID) Status {
	t.Helper()
	got, err := s.Redeem(id, id.Member, id.Resource)
	if err != nil || got.Session != SessionActive || got.Remaining <= 0 {
		t.Fatalf("service redemption = %+v, %v", got, err)
	}
	return got
}

func assertServiceDenied(t *testing.T, s *Service, id GrantID) {
	t.Helper()
	if s.Admit(id, id.Member, id.Resource) {
		t.Fatal("service admitted while authorization was disabled")
	}
	if got, err := s.Status(id, id.Member, id.Resource); got != (Status{}) || !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("disabled status = %+v, %v", got, err)
	}
	if got, err := s.Redeem(id, id.Member, id.Resource); got != (Status{}) || !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("disabled redemption = %+v, %v", got, err)
	}
	if got, err := s.IssueEligible("new member", sqliteResource); got != (GrantID{}) || !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("disabled issuance = %+v, %v", got, err)
	}
}

func assertSafety(t *testing.T, s *Service, want safetyState) {
	t.Helper()
	var got safetyState
	if err := s.store.sqlite.db.QueryRow("SELECT state FROM service_safety WHERE id = 1").Scan(&got); err != nil || got != want {
		t.Fatalf("persistent marker = %s, %v; want %s", got, err, want)
	}
}

func assertSafetyEvents(t *testing.T, db *sql.DB, want ...safetyEvent) {
	t.Helper()
	rows, err := db.Query("SELECT kind FROM service_events ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []safetyEvent
	for rows.Next() {
		var event safetyEvent
		if err := rows.Scan(&event); err != nil {
			t.Fatal(err)
		}
		got = append(got, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("service audit = %v; want %v", got, want)
	}
}

func serviceSQL(t *testing.T, s *Service, statement string) {
	t.Helper()
	if _, err := s.store.sqlite.db.Exec(statement); err != nil {
		t.Fatal(err)
	}
}

func serviceCommitHook(t *testing.T, s *Service, hook func() int) {
	t.Helper()
	conn, err := s.store.sqlite.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Raw(func(driverConn any) error {
		driverConn.(*sqlite3.SQLiteConn).RegisterCommitHook(hook)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestServiceInitializationAndCleanRestart(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	p := sqlitePolicy(t, "America/New_York")
	if s, err := OpenService(path, p); s != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("opening missing production database = %p, %v", s, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ordinary open created database: %v", err)
	}
	s := openTestService(t, path, f, true, nil)
	assertSafety(t, s, safetyUninitialized)
	assertServiceDenied(t, s, GrantID{})
	if got, err := s.ClockStatus(); err != nil || got.Initialized {
		t.Fatalf("fresh provisioning established clock trust: %+v, %v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestService(t, path, f, false, ErrServiceLocked)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated)
	if err := s.Recover(); err != nil || s.State() != ServiceReady {
		t.Fatalf("initialize = %s, %v", s.State(), err)
	}
	db := rawServiceDB(t, path)
	var marker safetyState
	if err := db.QueryRow("SELECT state FROM service_safety").Scan(&marker); err != nil || marker != safetyRunning {
		t.Fatalf("independent connection before first authorization = %s, %v", marker, err)
	}
	if err := s.Recover(); !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("recovery while ready = %v", err)
	}
	expiring := serviceIssue(t, s, "expiring")
	serviceRedeem(t, s, expiring)
	f.advance(20*time.Minute, 20*time.Minute)
	active := serviceIssue(t, s, "active")
	original := serviceRedeem(t, s, active)
	if !s.Admit(active, active.Member, active.Resource) || s.Admit(active, "different member", active.Resource) {
		t.Fatal("READY did not enforce the normal scope")
	}
	f.advance(10*time.Minute, 10*time.Minute)
	if err := s.Shutdown(context.Background(), syntheticQuiesced); err != nil || s.State() != ServiceDraining {
		t.Fatalf("verified shutdown = %s, %v", s.State(), err)
	}
	assertServiceDenied(t, s, active)

	s = openTestService(t, path, f, false, nil)
	if s.State() != ServiceReady {
		t.Fatalf("clean same-boot restart = %s", s.State())
	}
	assertSafety(t, s, safetyRunning)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyShutdown, safetyStarting, safetyStarted)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'initialized'", 1)
	got, err := s.Status(active, active.Member, active.Resource)
	if err != nil || got.Session != SessionActive || got.Deadline != original.Deadline || got.Remaining != 20*time.Minute {
		t.Fatalf("clean restart changed original session: %+v, %v", got, err)
	}
	got, err = s.Inspect(expiring, expiring.Member, expiring.Resource)
	if err != nil || got.Session != SessionExpired {
		t.Fatalf("shutdown did not reconcile expired reward: %+v, %v", got, err)
	}
}

func TestServiceRejectsMissingOrInconsistentInterlock(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change string
	}{
		{"missing row", "DELETE FROM service_safety"},
		{"marker audit mismatch", "UPDATE service_safety SET state = 'FAULTED'"},
		{"stale audit pointer", "INSERT INTO service_events (kind) VALUES ('storage_failure')"},
		{"wrong boot in clean marker", "UPDATE service_events SET boot_id = '" + secondBootID + "' WHERE kind = 'clean_shutdown'"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			s := readyService(t, path, f)
			if err := s.Shutdown(context.Background(), syntheticQuiesced); err != nil {
				t.Fatal(err)
			}
			db := rawServiceDB(t, path)
			if _, err := db.Exec(tt.change); err != nil {
				t.Fatal(err)
			}
			s = openTestService(t, path, f, false, ErrStorage)
			assertServiceDenied(t, s, GrantID{})
			if err := s.Recover(); tt.name == "wrong boot in clean marker" {
				// This valid-shaped mismatch can be faulted and then recovered.
				if err != nil {
					t.Fatalf("trusted recovery after recorded fault: %v", err)
				}
			} else if !errors.Is(err, ErrStorage) {
				t.Fatalf("trusted recovery accepted broken marker: %v", err)
			}
			if tt.name == "missing row" {
				assertClockSQLCount(t, s.store, "SELECT count(*) FROM service_safety", 0)
			}
		})
	}
	t.Run("invalid enum", func(t *testing.T) {
		path, f := servicePath(t), serviceClock()
		s := readyService(t, path, f)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		db := rawServiceDB(t, path)
		if _, err := db.Exec("PRAGMA ignore_check_constraints = ON; UPDATE service_safety SET state = 'INVALID'"); err != nil {
			t.Fatal(err)
		}
		opened, err := openService(path, sqlitePolicy(t, "America/New_York"), f, false)
		if opened != nil || !errors.Is(err, ErrStorage) {
			t.Fatalf("invalid marker open = %p, %v", opened, err)
		}
	})
}

func rawServiceDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestServiceUnsafeRestartAndRecovery(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	active := serviceIssue(t, s, "active")
	original := serviceRedeem(t, s, active)
	issued := serviceIssue(t, s, "unredeemed")
	terminal := serviceIssue(t, s, "terminal")
	serviceRedeem(t, s, terminal)
	terminalStatus, err := s.Terminate(terminal, terminal.Member, terminal.Resource)
	if err != nil || terminalStatus.Session != SessionForfeited {
		t.Fatalf("terminate = %+v, %v", terminalStatus, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestService(t, path, f, false, ErrServiceLocked)
	assertSafety(t, s, safetyFaulted)
	assertServiceDenied(t, s, active)
	assertForfeited(t, s.store, active, original)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE kind = 'forfeited' AND clock_terminal = 'service_safety'", 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestService(t, path, f, false, ErrServiceLocked)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyUnsafeRestart)
	assertServiceDenied(t, s, issued)
	if confirmed, err := s.Terminate(terminal, terminal.Member, terminal.Resource); err != nil || confirmed != terminalStatus {
		t.Fatalf("terminal status changed across unsafe restart: %+v, %v", confirmed, err)
	}
	old, _ := f.Observe()
	f.set(clock.Observation{}, errors.New("injected unavailable clock"))
	// Discovery of a new clock fault and recovery are distinct trusted steps.
	if err := s.Recover(); !errors.Is(err, ErrClockFault) {
		t.Fatalf("new fault during recovery = %v", err)
	}
	if err := s.Recover(); !errors.Is(err, ErrClockObservation) {
		t.Fatalf("invalid observation during recovery = %v", err)
	}
	assertServiceDenied(t, s, issued)
	assertSafety(t, s, safetyFaulted)
	f.set(old, nil)
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	assertSafety(t, s, safetyRunning)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyUnsafeRestart, safetyRecovered)
	assertForfeited(t, s.store, active, original)
	if _, err := s.Redeem(active, active.Member, active.Resource); !errors.Is(err, ErrDenied) {
		t.Fatalf("forfeited session could be redeemed: %v", err)
	}
	if _, err := s.IssueEligible(active.Member, "replacement resource"); !errors.Is(err, ErrDenied) {
		t.Fatalf("unsafe restart reset daily consumption: %v", err)
	}
	serviceRedeem(t, s, issued)
}

func TestServiceStartupFaults(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*fakeClock)
		reason faultReason
	}{
		{"clock drift", func(f *fakeClock) { f.advance(time.Minute, time.Minute+3*time.Second) }, faultDrift},
		{"changed boot", func(f *fakeClock) { f.reboot(secondBootID, sqliteLocal(12, 1)) }, faultBoot},
		{"bad grant audit", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			s := readyService(t, path, f)
			id := serviceIssue(t, s, "active")
			original := serviceRedeem(t, s, id)
			if err := s.Shutdown(context.Background(), syntheticQuiesced); err != nil {
				t.Fatal(err)
			}
			want := ErrClockFault
			kind := safetyClockFault
			if tt.change != nil {
				tt.change(f)
			} else {
				want = ErrStorage
				kind = safetyStorageFailure
				db := rawServiceDB(t, path)
				if _, err := db.Exec("DELETE FROM lifecycle_events WHERE kind = 'issued'"); err != nil {
					t.Fatal(err)
				}
			}
			s = openTestService(t, path, f, false, want)
			assertServiceDenied(t, s, id)
			assertSafety(t, s, safetyFaulted)
			assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyShutdown, safetyStarting, kind)
			if tt.change != nil {
				assertClockReason(t, s.store, tt.reason, false)
				assertForfeited(t, s.store, id, original)
			} else if err := s.Recover(); !errors.Is(err, ErrStorage) {
				t.Fatalf("inconsistent audit allowed trusted recovery: %v", err)
			}
		})
	}
	t.Run("unsafe marker and changed boot", func(t *testing.T) {
		path, f := servicePath(t), serviceClock()
		s := readyService(t, path, f)
		active := serviceIssue(t, s, "active")
		original := serviceRedeem(t, s, active)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		f.reboot(secondBootID, sqliteLocal(12, 1))
		s = openTestService(t, path, f, false, ErrClockFault)
		assertSafety(t, s, safetyFaulted)
		assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyUnsafeRestart)
		assertClockReason(t, s.store, faultBoot, false)
		assertForfeited(t, s.store, active, original)
	})
}

func TestServiceStorageFailureLocksAcrossLaterSuccess(t *testing.T) {
	for _, variant := range []string{"statement", "commit"} {
		t.Run(variant, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			s := readyService(t, path, f)
			active := serviceIssue(t, s, "active")
			original := serviceRedeem(t, s, active)
			if variant == "statement" {
				serviceSQL(t, s, `CREATE TEMP TRIGGER fail_issue BEFORE INSERT ON main.lifecycle_events
					WHEN NEW.kind = 'issued' BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END`)
			} else {
				serviceCommitHook(t, s, func() int { return 1 })
			}
			if got, err := s.IssueEligible("will fail", sqliteResource); got != (GrantID{}) || !errors.Is(err, ErrStorage) {
				t.Fatalf("failed storage operation returned %+v, %v", got, err)
			}
			if variant == "commit" {
				assertSafety(t, s, safetyRunning)
				serviceCommitHook(t, s, nil)
			} else {
				assertSafety(t, s, safetyFaulted)
				serviceSQL(t, s, "DROP TRIGGER fail_issue")
			}
			assertServiceDenied(t, s, active)
			if err := s.Shutdown(context.Background(), syntheticQuiesced); !errors.Is(err, ErrServiceLocked) {
				t.Fatalf("shutdown after storage failure = %v", err)
			}
			if err := s.Recover(); err != nil {
				t.Fatal(err)
			}
			assertSafety(t, s, safetyRunning)
			assertForfeited(t, s.store, active, original)
			assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyStorageFailure, safetyRecovered)
		})
	}
}

func TestServiceUnsafeShutdownStaysLocked(t *testing.T) {
	for _, variant := range []struct {
		name string
		want error
	}{
		{"missing quiescer", ErrQuiescence}, {"failed quiescence", ErrQuiescence}, {"cancelled quiescence", ErrQuiescence},
		{"shutdown write failure", ErrStorage}, {"shutdown commit failure", ErrStorage}, {"clock fault", ErrClockFault},
	} {
		t.Run(variant.name, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			s := readyService(t, path, f)
			active := serviceIssue(t, s, "active")
			original := serviceRedeem(t, s, active)
			ctx := context.Background()
			var q AuthorizationQuiescer = syntheticQuiesced
			kind := safetyStorageFailure
			switch variant.name {
			case "missing quiescer":
				q = nil
				kind = safetyQuiescenceFailed
			case "failed quiescence":
				q = testQuiescer(func(context.Context) error { return errors.New("synthetic authorization remains usable") })
				kind = safetyQuiescenceFailed
			case "cancelled quiescence":
				cancelCtx, cancel := context.WithCancel(ctx)
				ctx = cancelCtx
				cancel()
				kind = safetyQuiescenceFailed
			case "shutdown write failure":
				serviceSQL(t, s, `CREATE TEMP TRIGGER reject_clean BEFORE INSERT ON main.service_events
					WHEN NEW.kind = 'clean_shutdown' BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END`)
			case "shutdown commit failure":
				serviceCommitHook(t, s, func() int { return 1 })
			case "clock fault":
				f.advance(time.Minute, time.Minute+3*time.Second)
				kind = safetyClockFault
			}
			if err := s.Shutdown(ctx, q); !errors.Is(err, variant.want) || s.State() != ServiceLocked {
				t.Fatalf("failed shutdown = %s, %v; want LOCKED and %v", s.State(), err, variant.want)
			}
			assertServiceDenied(t, s, active)
			if variant.name == "shutdown commit failure" {
				assertSafety(t, s, safetyRunning)
				assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized)
				serviceCommitHook(t, s, nil)
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				s = openTestService(t, path, f, false, ErrServiceLocked)
				kind = safetyUnsafeRestart
			}
			assertSafety(t, s, safetyFaulted)
			assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, kind)
			assertForfeited(t, s.store, active, original)
		})
	}
}

func TestServiceConcurrentAuthorizationAndShutdown(t *testing.T) {
	f := serviceClock()
	observeEntered, unblockObservation := make(chan struct{}), make(chan struct{})
	source := testClockFunc(f.Observe)
	s := readyService(t, servicePath(t), source)
	active := serviceIssue(t, s, "active")
	serviceRedeem(t, s, active)
	s.store.sqlite.clock = testClockFunc(func() (clock.Observation, error) {
		s.store.sqlite.clock = source
		close(observeEntered)
		<-unblockObservation
		return f.Observe()
	})
	admitted := make(chan bool, 1)
	go func() { admitted <- s.Admit(active, active.Member, active.Resource) }()
	<-observeEntered
	draining, waitForTerminal := make(chan struct{}), make(chan struct{})
	shutdown := make(chan error, 1)
	go func() {
		shutdown <- s.Shutdown(context.Background(), testQuiescer(func(context.Context) error {
			close(draining)
			<-waitForTerminal
			return nil
		}))
	}()
	if s.State() != ServiceReady {
		t.Error("shutdown entered DRAINING while an authorization was in flight")
	}
	close(unblockObservation)
	if !<-admitted {
		t.Error("the in-flight authorization was not completed")
	}
	<-draining
	defer close(waitForTerminal)
	if s.State() != ServiceDraining {
		t.Errorf("shutdown state = %s", s.State())
	}
	assertServiceDenied(t, s, active)
	if err := s.Recover(); !errors.Is(err, ErrServiceLocked) {
		t.Errorf("concurrent recovery = %v", err)
	}
	if err := s.Close(); !errors.Is(err, ErrServiceLocked) {
		t.Errorf("concurrent close = %v", err)
	}
	if status, err := s.Terminate(active, active.Member, active.Resource); err != nil || status.Session != SessionForfeited {
		t.Errorf("safe terminal operation while draining = %+v, %v", status, err)
	}
	// Release the quiescer and finish the same shutdown.
	waitForTerminal <- struct{}{}
	if err := <-shutdown; err != nil {
		t.Fatal(err)
	}
}

func TestServiceConcurrentRecoveryAndAuthorization(t *testing.T) {
	f := serviceClock()
	s := openTestService(t, servicePath(t), f, true, nil)
	observing, resume := make(chan struct{}), make(chan struct{})
	s.store.sqlite.clock = testClockFunc(func() (clock.Observation, error) {
		s.store.sqlite.clock = f
		close(observing)
		<-resume
		return f.Observe()
	})
	recovered := make(chan error, 1)
	go func() { recovered <- s.Recover() }()
	<-observing
	func() {
		defer close(resume)
		assertServiceDenied(t, s, GrantID{})
	}()
	if err := <-recovered; err != nil {
		t.Fatal(err)
	}
	assertSafety(t, s, safetyRunning)
	serviceRedeem(t, s, serviceIssue(t, s, "after recovery"))
}

func TestServiceConcurrentFaultDuringShutdown(t *testing.T) {
	f := serviceClock()
	s := readyService(t, servicePath(t), f)
	active := serviceIssue(t, s, "active")
	serviceRedeem(t, s, active)
	draining, finish := make(chan struct{}), make(chan struct{})
	shutdown := make(chan error, 1)
	go func() {
		shutdown <- s.Shutdown(context.Background(), testQuiescer(func(context.Context) error {
			close(draining)
			<-finish
			return nil
		}))
	}()
	<-draining
	func() {
		defer close(finish)
		f.advance(time.Minute, time.Minute+3*time.Second)
		if _, err := s.Terminate(active, active.Member, active.Resource); !errors.Is(err, ErrClockFault) {
			t.Errorf("terminal operation did not detect clock fault: %v", err)
		}
		if s.State() != ServiceLocked {
			t.Errorf("state after fault during quiescence = %s", s.State())
		}
		if err := s.Recover(); !errors.Is(err, ErrServiceLocked) {
			t.Errorf("recovery while quiescer is in flight = %v", err)
		}
		if err := s.Close(); !errors.Is(err, ErrServiceLocked) {
			t.Errorf("close while quiescer is in flight = %v", err)
		}
	}()
	if err := <-shutdown; !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("shutdown after concurrent fault = %v", err)
	}
	assertSafety(t, s, safetyFaulted)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyClockFault)
}

func TestServiceConcurrentOwnership(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	p := sqlitePolicy(t, "America/New_York")
	s := readyService(t, path, f)
	id := serviceIssue(t, s, "active")
	serviceRedeem(t, s, id)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			contender, err := openService(path, p, f, false)
			if contender != nil || !errors.Is(err, ErrServiceOwnership) {
				t.Errorf("competing service = %p, %v", contender, err)
				if contender != nil {
					_ = contender.Close()
				}
			}
		})
	}
	wg.Wait()
	if !s.Admit(id, id.Member, id.Resource) {
		t.Fatal("contenders affected the running owner")
	}
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized)
}

func TestServiceProtectedPaths(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"symlink", "hardlink", "group-write directory", "public database"} {
		t.Run(name, func(t *testing.T) {
			probe := servicePath(t)
			var err error
			switch name {
			case "symlink":
				err = os.Symlink(path, probe)
			case "hardlink":
				err = os.Link(path, probe)
				t.Cleanup(func() { _ = os.Remove(probe) })
			case "group-write directory":
				probe = path
				dir := s.owner.directory.Name()
				err = os.Chmod(dir, 0770)
				t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
			case "public database":
				probe = path
				err = os.Chmod(path, 0644)
				t.Cleanup(func() { _ = os.Chmod(path, 0600) })
			}
			if err != nil {
				t.Fatal(err)
			}
			opened, err := openService(probe, sqlitePolicy(t, "America/New_York"), f, false)
			if opened != nil || (!errors.Is(err, ErrServiceOwnership) && !errors.Is(err, ErrStorage)) {
				t.Fatalf("unprotected path opened: %p, %v", opened, err)
			}
		})
	}
}

func TestServiceInvalidAuthorizationDoesNotFault(t *testing.T) {
	s := readyService(t, servicePath(t), serviceClock())
	if got, err := s.IssueEligible(" ", sqliteResource); got != (GrantID{}) || !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid input = %+v, %v", got, err)
	}
	if s.State() != ServiceReady {
		t.Fatal("invalid caller input faulted the service")
	}
	id := serviceIssue(t, s, "valid")
	if _, err := s.Redeem(id, id.Member, strings.Repeat("wrong", 2)); !errors.Is(err, ErrDenied) {
		t.Fatalf("incorrect resource = %v", err)
	}
	serviceRedeem(t, s, id)
}

func TestServiceDeniesAfterInconsistentDurableGrant(t *testing.T) {
	s := readyService(t, servicePath(t), serviceClock())
	id := serviceIssue(t, s, "inconsistent")
	at := sqliteLocal(12, 0)
	observation := syntheticSample(at)
	_, err := s.store.sqlite.db.Exec(`UPDATE grants SET grant_state = 'redeemed', session_state = 'active',
		redeemed_at = ?, deadline = ?, boot_id = ?, boot_started = ?, boot_deadline = ? WHERE member = ?`,
		encodeTime(at), encodeTime(at.Add(time.Minute)), observation.BootID,
		observation.BootBefore, observation.BootBefore+time.Minute, id.Member)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Status(id, id.Member, id.Resource); got != (Status{}) || !errors.Is(err, ErrStorage) {
		t.Fatalf("inconsistent persisted deadline = %+v, %v", got, err)
	}
	assertSafety(t, s, safetyFaulted)
	assertServiceDenied(t, s, id)
}
