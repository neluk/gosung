package lifecycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

func execSQLiteTest(t *testing.T, s *sqliteTimedStore, statement string, args ...any) {
	t.Helper()
	if _, err := s.sqlite.db.Exec(statement, args...); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteRejectsInvalidDatabase(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
		want string
	}{
		{"existing empty file", []byte{}, "unsupported lifecycle schema version 0"},
		{"non-SQLite file", []byte("preserve invalid database contents"), "not a database"},
		{"future schema", nil, "unsupported lifecycle schema version 4"},
		{"missing trigger", nil, "incomplete lifecycle schema"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := sqlitePath(t)
			if tt.data != nil {
				if err := os.WriteFile(path, tt.data, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				s := openSQLiteTest(t, path)
				if tt.name == "future schema" {
					execSQLiteTest(t, s, "PRAGMA user_version = 4")
				} else {
					execSQLiteTest(t, s, "DROP TRIGGER grants_forward_only")
				}
				closeSQLiteTest(t, s)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			s, err := OpenSQLite(path, sqlitePolicy(t, "America/New_York"))
			if s != nil || !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("open = %v, %v; want storage failure containing %q", s, err, tt.want)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("rejected database was changed: %v", err)
			}
		})
	}
}

func TestSQLiteIncompatiblePolicy(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	at := sqliteLocal(12, 0)
	id := sqliteIssue(t, s, at)
	sqliteRedeem(t, s, id, at)
	closeSQLiteTest(t, s)

	if opened, err := OpenSQLite(path, sqlitePolicy(t, "UTC")); opened != nil ||
		!errors.Is(err, ErrIncompatiblePolicy) || !errors.Is(err, ErrStorage) {
		t.Fatalf("incompatible policy opened: %v, %v", opened, err)
	}
	s = openSQLiteTest(t, path)
	if !s.Admit(id, id.Member, id.Resource, at) {
		t.Fatal("policy rejection altered the original record")
	}
	execSQLiteTest(t, s, "UPDATE lifecycle_policy SET identity = ?", "UTC|30|19:00")
	if got, err := s.Status(id, id.Member, id.Resource, at); got != (Status{}) || !errors.Is(err, ErrIncompatiblePolicy) {
		t.Fatalf("live policy mismatch = %+v, %v", got, err)
	}
	if s.Admit(id, id.Member, id.Resource, at) {
		t.Fatal("admitted with an incompatible database policy")
	}
}

func TestSQLiteDatabaseUnavailable(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	at := sqliteLocal(12, 0)
	id := sqliteIssue(t, s, at)
	sqliteRedeem(t, s, id, at)

	contender := openSQLiteTest(t, path)
	execSQLiteTest(t, contender, "PRAGMA busy_timeout = 0")
	lock, err := s.sqlite.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if got, err := contender.Status(id, id.Member, id.Resource, at); got != (Status{}) || !errors.Is(err, ErrStorage) {
		t.Fatalf("locked database status = %+v, %v", got, err)
	}
	if contender.Admit(id, id.Member, id.Resource, at) {
		t.Fatal("locked database admitted an active session")
	}
	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	if !contender.Admit(id, id.Member, id.Resource, at) {
		t.Fatal("admission did not recover after release of database lock")
	}
	closeSQLiteTest(t, s)
	if s.Admit(id, id.Member, id.Resource, at) {
		t.Fatal("closed database admitted an active session")
	}
	if got, err := s.Redeem(id, id.Member, id.Resource, at); got != (Status{}) || !errors.Is(err, ErrStorage) {
		t.Fatalf("closed database redemption = %+v, %v", got, err)
	}
}

func TestSQLitePathUnavailableOrReplaced(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	at := sqliteLocal(12, 0)
	id := sqliteIssue(t, s, at)
	sqliteRedeem(t, s, id, at)

	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if s.Admit(id, id.Member, id.Resource, at) {
		t.Fatal("admission succeeded using a database moved away from the configured path")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Status(id, id.Member, id.Resource, at); got != (Status{}) || !errors.Is(err, ErrStorage) {
		t.Fatalf("status from a replaced database path = %+v, %v", got, err)
	}
}

func TestSQLiteMissingOrInconsistentState(t *testing.T) {
	at := sqliteLocal(12, 0)
	for _, tt := range []struct {
		name   string
		change func(*testing.T, *sqliteTimedStore, GrantID)
	}{
		{"no grant", func(t *testing.T, s *sqliteTimedStore, id GrantID) {}},
		{"missing audit event", func(t *testing.T, s *sqliteTimedStore, id GrantID) {
			sqliteIssue(t, s, at)
			sqliteRedeem(t, s, id, at)
			execSQLiteTest(t, s, "DELETE FROM lifecycle_events WHERE kind = 'redeemed'")
		}},
		{"deadline conflicts with policy", func(t *testing.T, s *sqliteTimedStore, id GrantID) {
			sqliteIssue(t, s, at)
			execSQLiteTest(t, s, `UPDATE grants SET grant_state = 'redeemed', session_state = 'active',
				redeemed_at = ?, deadline = ?, boot_id = ?, boot_started = ?, boot_deadline = ? WHERE member = ?`,
				encodeTime(at), encodeTime(at.Add(time.Minute)), syntheticBootID,
				syntheticSample(at).BootBefore, syntheticSample(at).BootBefore+time.Minute, id.Member)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := sqlitePath(t)
			s := openSQLiteTest(t, path)
			day, err := s.policy.CalendarDay(at)
			if err != nil {
				t.Fatal(err)
			}
			id := GrantID{Member: sqliteMember, Resource: sqliteResource, Day: day}
			tt.change(t, s, id)
			closeSQLiteTest(t, s)
			s = openSQLiteTest(t, path)
			if s.Admit(id, id.Member, id.Resource, at) {
				t.Fatal("missing or inconsistent state admitted")
			}
			if got, err := s.Redeem(id, id.Member, id.Resource, at); err == nil || got != (Status{}) {
				t.Fatalf("inconsistent redemption = %+v, %v", got, err)
			}
		})
	}
}

func TestSQLiteAuditFailureRollsBackTransition(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	at := sqliteLocal(12, 0)
	const rejectAudit = `CREATE TEMP TRIGGER fail_audit BEFORE INSERT ON main.lifecycle_events
		BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`
	execSQLiteTest(t, s, rejectAudit)
	got, err := s.IssueEligible(sqliteMember, sqliteResource, at)
	if got != (GrantID{}) || !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), "injected audit failure") {
		t.Fatalf("issuance with failing audit = %+v, %v", got, err)
	}
	second := openSQLiteTest(t, path)
	var grants, events int
	err = second.sqlite.db.QueryRow("SELECT (SELECT count(*) FROM grants), (SELECT count(*) FROM lifecycle_events)").Scan(&grants, &events)
	if err != nil || grants != 0 || events != 0 {
		t.Fatalf("failed issuance left %d grants and %d events: %v", grants, events, err)
	}
	id := sqliteIssue(t, second, at)
	gotStatus, err := s.Redeem(id, id.Member, id.Resource, at)
	if gotStatus != (Status{}) || !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), "injected audit failure") {
		t.Fatalf("redemption with failing audit = %+v, %v", gotStatus, err)
	}
	if got := sqliteStatus(t, second, id, at); got != (Status{Grant: GrantIssued, Session: SessionNone}) {
		t.Fatalf("failed redemption consumed grant: %+v", got)
	}
	assertSQLiteEvents(t, second.sqlite.db, id, map[string]time.Time{"issued": at})
	if got := sqliteRedeem(t, second, id, at); got.Session != SessionActive {
		t.Fatalf("redemption retry after failed transaction = %+v", got)
	}
}

func TestSQLiteCommitFailureRollsBackStateAndAudit(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	at := sqliteLocal(12, 0)
	id := sqliteIssue(t, s, at)
	conn, err := s.sqlite.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Raw(func(driverConn any) error {
		driverConn.(*sqlite3.SQLiteConn).RegisterCommitHook(func() int { return 1 })
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := s.Redeem(id, id.Member, id.Resource, at)
	var sqliteErr sqlite3.Error
	if got != (Status{}) || !errors.Is(err, ErrStorage) || !errors.As(err, &sqliteErr) ||
		sqliteErr.ExtendedCode != sqlite3.ErrConstraintCommitHook {
		t.Fatalf("redemption with failed commit = %+v, %v", got, err)
	}
	closeSQLiteTest(t, s)
	s = openSQLiteTest(t, path)
	if got := sqliteStatus(t, s, id, at); got != (Status{Grant: GrantIssued, Session: SessionNone}) {
		t.Fatalf("failed commit consumed grant: %+v", got)
	}
	assertSQLiteEvents(t, s.sqlite.db, id, map[string]time.Time{"issued": at})
	if got := sqliteRedeem(t, s, id, at); got.Session != SessionActive {
		t.Fatalf("recovered redemption = %+v", got)
	}
}

func TestSQLiteConstraints(t *testing.T) {
	s := openSQLiteTest(t, sqlitePath(t))
	// Force each operation onto a fresh connection to verify the DSN applies
	// enforcement even when database/sql replaces the initial connection.
	s.sqlite.db.SetMaxIdleConns(0)
	tx, err := s.sqlite.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySQLiteSettings(tx); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	at := sqliteLocal(12, 0)
	id := sqliteIssue(t, s, at)
	for _, tt := range []struct {
		name, statement string
	}{
		{"unique member and day", `INSERT INTO grants (member, reward_day, resource, issued_at, midnight, grant_state, session_state)
			SELECT member, reward_day, 'other resource', issued_at, midnight, grant_state, session_state FROM grants`},
		{"issued state has no session", "UPDATE grants SET grant_state = 'expired', session_state = 'active'"},
		{"audit foreign key", `INSERT INTO lifecycle_events (member, reward_day, kind, occurred_at)
			SELECT 'missing member', reward_day, 'issued', issued_at FROM grants`},
		{"grant deletion", "DELETE FROM grants"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var sqliteErr sqlite3.Error
			if _, err := s.sqlite.db.Exec(tt.statement); !errors.As(err, &sqliteErr) || sqliteErr.Code != sqlite3.ErrConstraint {
				t.Fatalf("constraint did not reject change: %v", err)
			}
		})
	}
	start := sqliteRedeem(t, s, id, at)
	for _, tt := range []struct {
		name, statement string
	}{
		{"immutable redemption time", `UPDATE grants SET session_state = 'expired', terminal_at = deadline, redeemed_at = midnight`},
		{"immutable deadline", `UPDATE grants SET session_state = 'expired', terminal_at = deadline, deadline = midnight`},
		{"immutable resource", `UPDATE grants SET session_state = 'expired', terminal_at = deadline, resource = 'other resource'`},
		{"no replacement", "INSERT OR REPLACE INTO grants (member, reward_day, resource, issued_at, midnight, grant_state, session_state) " +
			"SELECT member, reward_day, resource, issued_at, midnight, 'issued', 'none' FROM grants"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var sqliteErr sqlite3.Error
			if _, err := s.sqlite.db.Exec(tt.statement); !errors.As(err, &sqliteErr) || sqliteErr.ExtendedCode != sqlite3.ErrConstraintTrigger {
				t.Fatalf("transition constraint did not reject change: %v", err)
			}
		})
	}
	if got := sqliteStatus(t, s, id, at); got != start {
		t.Fatalf("rejected writes changed the session: %+v", got)
	}
	if s.Admit(id, id.Member, id.Resource, start.Deadline) {
		t.Fatal("session admitted at the deadline")
	}
	if _, err := s.sqlite.db.Exec("UPDATE grants SET session_state = 'active', terminal_at = NULL"); err == nil {
		t.Fatal("terminal expiry can be reverted")
	}
}
