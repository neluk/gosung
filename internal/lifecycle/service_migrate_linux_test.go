package lifecycle

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"gosung/internal/policy"
)

type v2ServiceFixture struct {
	active, issued, terminal GrantID
	original, forfeited      Status
	baseline                 clockState
}

func createServiceV2(t *testing.T, path string, p policy.Policy, mode string) v2ServiceFixture {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	db := rawServiceDB(t, path)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := execSchema(tx, lifecycleSchemaV2); err != nil {
		t.Fatal(err)
	}
	identity, err := p.StorageIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO lifecycle_policy (id, identity) VALUES (1, ?)", identity); err != nil {
		t.Fatal(err)
	}
	at := sqliteLocal(12, 0)
	o := syntheticSample(at)
	sample := clockView{Observation: o, baseline: o, wallHigh: o.Wall}
	if err := saveClockTransition(tx, "initialized", "", &o, o); err != nil {
		t.Fatal(err)
	}
	op := grantTransaction{tx: tx}
	makeGrant := func(member string, redeemGrant bool) (GrantID, Status) {
		t.Helper()
		id, err := issue(p, op.update, member, sqliteResource, o.Wall, &sample)
		if err != nil || op.failure != nil {
			t.Fatalf("fixture issue: %v, %v", err, op.failure)
		}
		if !redeemGrant {
			return id, Status{}
		}
		status, err := access(p, op.update, id, member, sqliteResource, o.Wall, &sample, redeem(p, &sample))
		if err != nil || op.failure != nil || status.Session != SessionActive {
			t.Fatalf("fixture redemption: %+v, %v, %v", status, err, op.failure)
		}
		status.Deadline = status.Deadline.UTC()
		return id, status
	}
	active, original := makeGrant("v2 active", true)
	issued, _ := makeGrant("v2 unredeemed", false)
	terminal, _ := makeGrant("v2 terminal", true)
	forfeited, err := access(p, op.update, terminal, terminal.Member, terminal.Resource, o.Wall, &sample, terminate)
	if err != nil || op.failure != nil || forfeited.Session != SessionForfeited {
		t.Fatalf("fixture termination: %+v, %v, %v", forfeited, err, op.failure)
	}
	forfeited.Deadline = forfeited.Deadline.UTC()
	if mode == "faulted" {
		if err := persistFault(tx, clockFault{reason: faultSource}, o); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "rollback" {
		// The existing event collides only after v3 DDL, copying and
		// trigger installation, when migration tries to forfeit the session.
		if _, err := tx.Exec(`INSERT INTO lifecycle_events (member, reward_day, kind, clock_terminal)
			VALUES (?, ?, 'forfeited', 'clock_fault')`, active.Member, rewardDay(memberDay{active.Member, active.Day})); err != nil {
			t.Fatal(err)
		}
	}
	baseline, _, err := loadClockState(tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("PRAGMA user_version = 2"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return v2ServiceFixture{active, issued, terminal, original, forfeited, baseline}
}

func TestServiceSchemaV2Migration(t *testing.T) {
	for _, mode := range []string{"healthy", "faulted"} {
		t.Run(mode, func(t *testing.T) {
			path, f := servicePath(t), serviceClock()
			p := sqlitePolicy(t, "America/New_York")
			old := createServiceV2(t, path, p, mode)
			want := ErrServiceLocked
			if mode == "faulted" {
				want = ErrClockFault
			}
			s := openTestService(t, path, f, false, want)
			// A pre-existing clock fault can additionally fault the service.
			state := safetyUninitialized
			if mode == "faulted" {
				state = safetyFaulted
				assertClockReason(t, s.store, faultSource, false)
				assertSafetyEvents(t, s.store.sqlite.db, safetyMigrated, safetyClockFault)
			} else {
				assertSafetyEvents(t, s.store.sqlite.db, safetyMigrated)
			}
			assertSafety(t, s, state)
			assertServiceDenied(t, s, old.active)
			assertServiceDenied(t, s, old.issued)
			var version int
			if err := s.store.sqlite.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != lifecycleSchemaVersion {
				t.Fatalf("schema version = %d, %v", version, err)
			}
			assertForfeited(t, s.store, old.active, old.original)
			if got, err := s.Inspect(old.terminal, old.terminal.Member, old.terminal.Resource); err != nil || got != old.forfeited {
				t.Fatalf("migration changed terminal state: %+v, %v", got, err)
			}
			at := sqliteLocal(12, 0)
			assertSQLiteEvents(t, s.store.sqlite.db, old.active, map[string]time.Time{"issued": at, "redeemed": at, "forfeited": {}})
			assertSQLiteEvents(t, s.store.sqlite.db, old.terminal, map[string]time.Time{"issued": at, "redeemed": at, "forfeited": at})
			var boot string
			var started, deadline time.Duration
			err := s.store.sqlite.db.QueryRow("SELECT boot_id, boot_started, boot_deadline FROM grants WHERE member = ?", old.active.Member).
				Scan(&boot, &started, &deadline)
			sample := syntheticSample(at)
			if err != nil || boot != sample.BootID || started != sample.BootBefore || deadline != sample.BootBefore+30*time.Minute {
				t.Fatalf("migration changed elapsed deadline: %s %s %s, %v", boot, started, deadline, err)
			}
			err = s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
				got, _, err := loadClockState(tx)
				if err != nil || got != old.baseline {
					t.Errorf("migration changed clock state: %+v, %v; want %+v", got, err, old.baseline)
				}
				return nil, err
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Recover(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.IssueEligible(old.active.Member, "different resource"); !errors.Is(err, ErrDenied) {
				t.Fatalf("migration reset daily consumption: %v", err)
			}
			serviceRedeem(t, s, old.issued)
			assertForfeited(t, s.store, old.active, old.original)
		})
	}
}

func TestServiceSchemaV2MigrationRollback(t *testing.T) {
	path := servicePath(t)
	p := sqlitePolicy(t, "America/New_York")
	createServiceV2(t, path, p, "rollback")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // Repeated rejection also verifies ownership release on startup failure.
		s, err := openService(path, p, serviceClock(), false)
		if s != nil || !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), "UNIQUE constraint failed") {
			t.Fatalf("failed v2 migration opened: %p, %v", s, err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("failed v2 migration modified database: %v", err)
	}
}
