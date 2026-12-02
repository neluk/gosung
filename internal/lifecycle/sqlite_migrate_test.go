package lifecycle

import (
	"bytes"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"gosung/internal/policy"
)

func createSQLiteV1(t *testing.T, path string, p policy.Policy) *sql.DB {
	t.Helper()
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "_foreign_keys=on&_recursive_triggers=on"}
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := execSchema(tx, lifecycleSchemaV1); err != nil {
		t.Fatal(err)
	}
	identity, err := p.StorageIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO lifecycle_policy (id, identity) VALUES (1, ?)", identity); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("PRAGMA user_version = 1"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return db
}

func insertSQLiteV1Grant(t *testing.T, db *sql.DB, p policy.Policy, member string, at time.Time, state SessionState) (GrantID, Status) {
	t.Helper()
	day, err := p.CalendarDay(at)
	if err != nil {
		t.Fatal(err)
	}
	midnight, err := p.NextLocalMidnight(at)
	if err != nil {
		t.Fatal(err)
	}
	key := rewardDay(memberDay{member: member, day: day})
	id := GrantID{Member: member, Resource: sqliteResource, Day: day}
	_, err = db.Exec(`INSERT INTO grants
		(member, reward_day, resource, issued_at, midnight, grant_state, session_state)
		VALUES (?, ?, ?, ?, ?, 'issued', 'none')`, member, key, id.Resource, encodeTime(at), encodeTime(midnight))
	if err != nil {
		t.Fatal(err)
	}
	if state == SessionNone {
		return id, Status{Grant: GrantIssued, Session: SessionNone}
	}
	deadline, err := p.RedemptionDeadline(at)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`UPDATE grants SET grant_state = 'redeemed', session_state = 'active', redeemed_at = ?, deadline = ?
		WHERE member = ? AND reward_day = ?`, encodeTime(at), encodeTime(deadline), member, key)
	if err != nil {
		t.Fatal(err)
	}
	if state == SessionForfeited {
		if _, err := db.Exec(`UPDATE grants SET session_state = 'forfeited', terminal_at = ? WHERE member = ?`,
			encodeTime(at.Add(time.Minute)), member); err != nil {
			t.Fatal(err)
		}
	}
	if state == SessionExpired {
		if _, err := db.Exec(`UPDATE grants SET session_state = 'expired', terminal_at = ? WHERE member = ?`,
			encodeTime(deadline), member); err != nil {
			t.Fatal(err)
		}
	}
	return id, Status{Grant: GrantRedeemed, Session: state, RedeemedAt: at, Deadline: deadline.UTC()}
}

func TestSQLiteClockSchemaMigration(t *testing.T) {
	path := sqlitePath(t)
	p := sqlitePolicy(t, "America/New_York")
	db := createSQLiteV1(t, path, p)
	at := sqliteLocal(12, 0)
	active, activeStart := insertSQLiteV1Grant(t, db, p, "active", at, SessionActive)
	issued, issuedStatus := insertSQLiteV1Grant(t, db, p, "unredeemed", at, SessionNone)
	forfeited, forfeitedStatus := insertSQLiteV1Grant(t, db, p, "forfeited", at, SessionForfeited)
	expired, expiredStatus := insertSQLiteV1Grant(t, db, p, "expired", at, SessionExpired)
	lapsed, _ := insertSQLiteV1Grant(t, db, p, "lapsed", at.AddDate(0, 0, -1), SessionNone)
	if _, err := db.Exec("UPDATE grants SET grant_state = 'expired', terminal_at = midnight WHERE member = ?", lapsed.Member); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	f := &fakeClock{sample: syntheticSample(at.Add(2 * time.Minute))}
	s := clockStore(t, path, "America/New_York", f)
	var version int
	if err := s.sqlite.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != lifecycleSchemaVersion {
		t.Fatalf("migration schema version = %d, %v", version, err)
	}
	activeStart.Session = SessionForfeited
	for _, tt := range []struct {
		id   GrantID
		want Status
	}{
		{active, activeStart}, {issued, issuedStatus}, {forfeited, forfeitedStatus}, {expired, expiredStatus},
		{lapsed, Status{Grant: GrantExpired, Session: SessionNone}},
	} {
		if got, err := s.Inspect(tt.id, tt.id.Member, tt.id.Resource); err != nil || got != tt.want {
			t.Fatalf("migration changed %q: %+v, %v; want %+v", tt.id.Member, got, err, tt.want)
		}
	}
	if s.Admit(active, active.Member, active.Resource) {
		t.Fatal("migration recovered unverifiable active reward")
	}
	if _, err := s.Redeem(issued, issued.Member, issued.Resource); !errors.Is(err, ErrClockUninitialized) {
		t.Fatalf("migration authorized without initialization: %v", err)
	}
	assertSQLiteEvents(t, s.sqlite.db, active, map[string]time.Time{"issued": at, "redeemed": at, "forfeited": {}})
	assertSQLiteEvents(t, s.sqlite.db, issued, map[string]time.Time{"issued": at})
	assertSQLiteEvents(t, s.sqlite.db, forfeited, map[string]time.Time{"issued": at, "redeemed": at, "forfeited": at.Add(time.Minute)})
	assertSQLiteEvents(t, s.sqlite.db, expired, map[string]time.Time{"issued": at, "redeemed": at, "session_expired": at.Add(30 * time.Minute)})
	assertSQLiteEvents(t, s.sqlite.db, lapsed, map[string]time.Time{"issued": at.AddDate(0, 0, -1), "grant_expired": sqliteLocal(0, 0)})
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'migration'", 1)
	assertClockSQLCount(t, s, "SELECT count(*) FROM lifecycle_events WHERE kind = 'forfeited' AND clock_terminal = 'migration' AND occurred_at IS NULL", 1)
	closeSQLiteTest(t, s)
	s = clockStore(t, path, "America/New_York", f)
	if err := s.RecoverClock(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueEligible(active.Member, "other resource"); !errors.Is(err, ErrDenied) {
		t.Fatalf("migration reset eligibility: %v", err)
	}
	assertForfeited(t, s, active, activeStart)
	clockRedeem(t, s, issued)
	assertClockSQLCount(t, s, "SELECT count(*) FROM grants", 5)
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'migration'", 1)
}

func TestSQLiteClockSchemaMigrationRollback(t *testing.T) {
	path := sqlitePath(t)
	p := sqlitePolicy(t, "America/New_York")
	db := createSQLiteV1(t, path, p)
	at := sqliteLocal(12, 0)
	id, _ := insertSQLiteV1Grant(t, db, p, "active", at, SessionActive)
	key := rewardDay(memberDay{member: id.Member, day: id.Day})
	// This version 1 inconsistency collides with the migration's forfeiture
	// audit after table copies have started, exercising the DDL rollback.
	if _, err := db.Exec(`INSERT INTO lifecycle_events (member, reward_day, kind, occurred_at)
		VALUES (?, ?, 'forfeited', ?)`, id.Member, key, encodeTime(at)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLiteWithClock(path, p, &fakeClock{sample: syntheticSample(at)})
	if s != nil || !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), "UNIQUE constraint failed") {
		t.Fatalf("failed migration opened store: %v, %v", s, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("failed migration changed prior database: %v", err)
	}
}
