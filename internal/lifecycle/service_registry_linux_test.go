package lifecycle

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/mattn/go-sqlite3"
)

func TestResourceRegistryAuditAndRecovery(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := openTestService(t, path, f, true, nil)
	resource := Resource{ID: "desk", AdapterUID: 1234, WatchdogUID: 5678}
	for range 2 {
		if err := s.EnrollResource(resource, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.EnrollResource(Resource{ID: "desk", AdapterUID: 1235, WatchdogUID: 5678}, 0); !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("rebind = %v", err)
	}
	if err := s.InitializeBy(0); err != nil {
		t.Fatal(err)
	}
	var id GrantID
	for range 2 {
		var err error
		id, err = s.IssueSimulated("subject", resource.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	active, err := s.AdapterSession(resource.AdapterUID, id, AdapterRedeem)
	if err != nil || active.Session != SessionActive {
		t.Fatalf("redeem = %+v, %v", active, err)
	}
	for range 2 {
		status, err := s.RevokeBy(id, 0)
		if err != nil || status.Session != SessionForfeited || status.Deadline != active.Deadline {
			t.Fatalf("revoke = %+v, %v", status, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestService(t, path, f, false, ErrServiceLocked)
	if err := s.InitializeBy(0); !errors.Is(err, ErrDenied) {
		t.Fatalf("initialization used for recovery: %v", err)
	}
	if err := s.RecoverBy(0); err != nil {
		t.Fatal(err)
	}
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM admin_events WHERE actor_uid = 0", 5)
	assertClockSQLCount(t, s.store, `SELECT count(*) FROM admin_events a JOIN service_events s
		ON a.service_event_id = s.id AND a.kind = s.kind WHERE a.kind IN ('initialized', 'recovered')`, 2)
	assertClockSQLCount(t, s.store, `SELECT count(*) FROM admin_events a JOIN lifecycle_events l
		USING (member, reward_day) WHERE a.kind = 'revoked' AND l.kind = 'forfeited'`, 1)
	assertClockSQLCount(t, s.store, `SELECT count(*) FROM admin_events a JOIN resource_registry r
		ON r.event_id = a.id AND r.adapter_uid = a.adapter_uid AND r.watchdog_uid = a.watchdog_uid
		WHERE a.kind = 'enrolled'`, 1)
	if _, err := s.AdapterSession(resource.AdapterUID, id, AdapterRedeem); !errors.Is(err, ErrDenied) {
		t.Fatalf("recovery revived forfeited session: %v", err)
	}
}

func TestRegistryChangesAndAdministratorAuditAreAtomic(t *testing.T) {
	t.Run("enrollment", func(t *testing.T) {
		s := readyService(t, servicePath(t), serviceClock())
		serviceSQL(t, s, `CREATE TEMP TRIGGER reject_resource BEFORE INSERT ON main.resource_registry
			BEGIN SELECT RAISE(ABORT, 'reject resource row after audit insert'); END`)
		if err := s.EnrollResource(Resource{ID: "desk", AdapterUID: 12, WatchdogUID: 13}, 0); !errors.Is(err, ErrStorage) {
			t.Fatalf("enroll with storage failure = %v", err)
		}
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM resource_registry", 0)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM admin_events", 0)
		assertSafety(t, s, safetyFaulted)
	})
	t.Run("initialization", func(t *testing.T) {
		s := openTestService(t, servicePath(t), serviceClock(), true, nil)
		serviceSQL(t, s, `CREATE TEMP TRIGGER reject_initialize BEFORE INSERT ON main.admin_events
			BEGIN SELECT RAISE(ABORT, 'reject administrator audit after clock and safety changes'); END`)
		if err := s.InitializeBy(0); !errors.Is(err, ErrStorage) || s.State() != ServiceLocked {
			t.Fatalf("initialization without audit = %v, %s", err, s.State())
		}
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM admin_events", 0)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM service_events WHERE kind = 'initialized'", 0)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'initialized'", 0)
	})
	t.Run("simulation", func(t *testing.T) {
		s := readyService(t, servicePath(t), serviceClock())
		if err := s.EnrollResource(Resource{ID: "desk", AdapterUID: 12, WatchdogUID: 13}, 0); err != nil {
			t.Fatal(err)
		}
		serviceSQL(t, s, `CREATE TEMP TRIGGER reject_issue BEFORE INSERT ON main.admin_events
			WHEN NEW.kind = 'simulated_issue' BEGIN SELECT RAISE(ABORT, 'reject simulation audit'); END`)
		if _, err := s.IssueSimulated("subject", "desk", 0); !errors.Is(err, ErrStorage) {
			t.Fatalf("simulation without audit = %v", err)
		}
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM grants", 0)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events", 0)
		assertSafety(t, s, safetyFaulted)
	})
}

func TestResourceSchemaV3Migration(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	active := serviceIssue(t, s, "active")
	start := serviceRedeem(t, s, active)
	unredeemed := serviceIssue(t, s, "unredeemed")
	downgradeFixtureV3(t, s, path)

	s = openTestService(t, path, f, false, nil)
	var version int
	if err := s.store.sqlite.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != lifecycleSchemaVersion {
		t.Fatalf("schema version = %d, %v", version, err)
	}
	if _, err := s.AdapterSession(19, active, AdapterStatus); !errors.Is(err, ErrAdapterDenied) {
		t.Fatalf("migration implicitly authorized legacy resource: %v", err)
	}
	if got, err := s.Status(active, active.Member, active.Resource); err != nil || got != start {
		t.Fatalf("migration changed approved durable record: %+v, %v; want %+v", got, err, start)
	}
	if x, err := s.Inspect(unredeemed, unredeemed.Member, unredeemed.Resource); err != nil || x.Grant != GrantIssued {
		t.Fatalf("migration changed unredeemed grant: %+v, %v", x, err)
	}
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM resource_registry", 0)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events", 3)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events", 1)
	assertSafetyEvents(t, s.store.sqlite.db, safetyCreated, safetyInitialized, safetyShutdown, safetyStarting, safetyStarted)
}

func downgradeFixtureV3(t *testing.T, s *Service, path string) {
	t.Helper()
	if err := s.Shutdown(context.Background(), syntheticQuiesced); err != nil {
		t.Fatal(err)
	}
	db := rawServiceDB(t, path)
	if _, err := db.Exec("DROP TABLE consumption_fences; DROP TABLE storage_recovery_events; DROP INDEX admin_grant_action; DROP TABLE resource_registry; DROP TABLE admin_events; PRAGMA user_version = 3"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// Reconstruct a coherent migrated-version fixture. A schema downgrade
	// with a newer protected receipt now correctly looks like stale storage.
	owner, err := acquireServiceOwnership(path)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.close()
	if _, err := owner.lockDatabase(path, false); err != nil {
		t.Fatal(err)
	}
	e, err := openSecurityEvidence(owner, path, s.evidence.policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.begin("open"); err != nil {
		t.Fatal(err)
	}
	e.copy = recoveryCopy{}
	e.primary, _, err = owner.readPrimaryReceipt()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.settle(false); err != nil {
		t.Fatal(err)
	}
}

func TestResourceSchemaV3MigrationRollback(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	serviceRedeem(t, s, serviceIssue(t, s, "active"))
	downgradeFixtureV3(t, s, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", sqliteURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reachedIndex := false
	if err := conn.Raw(func(c any) error {
		c.(*sqlite3.SQLiteConn).RegisterAuthorizer(func(operation int, name, _, _ string) int {
			if operation == sqlite3.SQLITE_CREATE_INDEX && name == "admin_grant_action" {
				reachedIndex = true
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	p := sqlitePolicy(t, "America/New_York")
	identity, err := p.StorageIdentity()
	if err != nil {
		t.Fatal(err)
	}
	storage := &sqliteStore{db: db, path: path, file: file, identity: identity,
		serviceOwned: true, evidenceID: s.evidence.installation}
	if err := storage.initialize(false); err == nil || !strings.Contains(err.Error(), "not authorized") || !reachedIndex {
		t.Fatalf("injected migration rejection = %v, reached index %v", err, reachedIndex)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("registry migration failed to roll back exactly: %v", err)
	}
	s = openTestService(t, path, f, false, nil)
	assertSafety(t, s, safetyRunning)
}
