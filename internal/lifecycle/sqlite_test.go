package lifecycle

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

const sqliteMember = "member-'?--"
const sqliteResource = "desktop-a"

func sqlitePolicy(t *testing.T, timezone string) policy.Policy {
	t.Helper()
	p, err := policy.ParseYAML([]byte("timezone: " + timezone + "\nreward_minutes: 30\ndaily_cutoff: '19:00'\n"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const syntheticBootID = "11111111-1111-4111-8111-111111111111"

type clockFunc func() (clock.Observation, error)

func (f clockFunc) Observe() (clock.Observation, error) { return f() }

func syntheticSample(at time.Time) clock.Observation {
	boot := at.Sub(time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC))
	return clock.Observation{Wall: at, BootID: syntheticBootID, BootBefore: boot, BootAfter: boot}
}

// The Phase 3A tests script trusted time through a source rather than providing
// timestamps to the durable lifecycle.
type sqliteTimedStore struct {
	*DurableStore
	mu sync.Mutex
	at time.Time
}

func (s *sqliteTimedStore) IssueEligible(member, resource string, at time.Time) (GrantID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at = at
	return s.DurableStore.IssueEligible(member, resource)
}

func (s *sqliteTimedStore) Redeem(id GrantID, member, resource string, at time.Time) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at = at
	return s.DurableStore.Redeem(id, member, resource)
}

func (s *sqliteTimedStore) Status(id GrantID, member, resource string, at time.Time) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at = at
	return s.DurableStore.Status(id, member, resource)
}

func (s *sqliteTimedStore) Admit(id GrantID, member, resource string, at time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at = at
	return s.DurableStore.Admit(id, member, resource)
}

func (s *sqliteTimedStore) Terminate(id GrantID, member, resource string, at time.Time) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at = at
	return s.DurableStore.Terminate(id, member, resource)
}

func openSQLiteTest(t *testing.T, path string) *sqliteTimedStore {
	t.Helper()
	return openTimedSQLite(t, path, sqlitePolicy(t, "America/New_York"), sqliteLocal(0, 0))
}

func openTimedSQLite(t *testing.T, path string, p policy.Policy, start time.Time) *sqliteTimedStore {
	t.Helper()
	s := &sqliteTimedStore{at: start}
	if _, err := os.Stat(path); err == nil {
		// Resume the prior synthetic clock tick at startup.
		uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
		db, err := sql.Open("sqlite3", uri.String())
		if err != nil {
			t.Fatal(err)
		}
		var wall []byte
		readErr := db.QueryRow("SELECT last_wall FROM clock_state WHERE id = 1").Scan(&wall)
		closeErr := db.Close()
		if err := errors.Join(readErr, closeErr, decodeTime(wall, &s.at)); err != nil {
			t.Fatal(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	store, err := OpenSQLiteWithClock(path, p, clockFunc(func() (clock.Observation, error) {
		return syntheticSample(s.at), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	s.DurableStore = store
	t.Cleanup(func() { closeSQLiteTest(t, s) })
	if err := s.RecoverClock(); err != nil && !errors.Is(err, ErrClockHealthy) {
		t.Fatal(err)
	}
	return s
}

func closeSQLiteTest(t *testing.T, s interface{ Close() error }) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func sqlitePath(t *testing.T) string {
	return filepath.Join(t.TempDir(), "lifecycle?test#.sqlite")
}

func sqliteLocal(hour, minute int) time.Time {
	return time.Date(2024, time.February, 15, hour+5, minute, 0, 0, time.UTC)
}

func sqliteIssue(t *testing.T, s *sqliteTimedStore, at time.Time) GrantID {
	t.Helper()
	id, err := s.IssueEligible(sqliteMember, sqliteResource, at)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func sqliteRedeem(t *testing.T, s *sqliteTimedStore, id GrantID, at time.Time) Status {
	t.Helper()
	status, err := s.Redeem(id, id.Member, id.Resource, at)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func sqliteStatus(t *testing.T, s *sqliteTimedStore, id GrantID, at time.Time) Status {
	t.Helper()
	status, err := s.Status(id, id.Member, id.Resource, at)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func assertSQLiteEvents(t *testing.T, db *sql.DB, id GrantID, want map[string]time.Time) {
	t.Helper()
	rows, err := db.Query("SELECT kind, occurred_at FROM lifecycle_events WHERE member = ? AND reward_day = ?",
		id.Member, rewardDay(memberDay{id.Member, id.Day}))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var kind string
		var encoded []byte
		if err := rows.Scan(&kind, &encoded); err != nil {
			t.Fatal(err)
		}
		var at time.Time
		if err := decodeTime(encoded, &at); err != nil {
			t.Fatal(err)
		}
		if expected, ok := want[kind]; !ok || !at.Equal(expected) {
			t.Errorf("unexpected audit event %q at %v, expected %v", kind, at, expected)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != len(want) {
		t.Fatalf("found %d audit events, expected %d", count, len(want))
	}
}

func TestSQLiteInitializeAndReopen(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("new database has group or other access: %v", info.Mode())
	}
	var version int
	if err := s.sqlite.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != lifecycleSchemaVersion {
		t.Fatalf("schema version = %d, %v", version, err)
	}
	issued := sqliteLocal(8, 0)
	id := sqliteIssue(t, s, issued)
	closeSQLiteTest(t, s)
	s = openSQLiteTest(t, path)
	if got := sqliteIssue(t, s, issued.Add(time.Hour)); got != id {
		t.Fatalf("reopened grant identity = %+v, want %+v", got, id)
	}
	if status := sqliteStatus(t, s, id, issued.Add(time.Hour)); status != (Status{Grant: GrantIssued, Session: SessionNone}) {
		t.Fatalf("reopened issuance = %+v", status)
	}
	assertSQLiteEvents(t, s.sqlite.db, id, map[string]time.Time{"issued": issued})
}

func TestSQLiteIndependentConnectionIssuance(t *testing.T) {
	path := sqlitePath(t)
	first, second := openSQLiteTest(t, path), openSQLiteTest(t, path)
	at, sameDayNextUTCDate := sqliteLocal(8, 0), sqliteLocal(21, 0)
	id := sqliteIssue(t, first, at)
	if got := sqliteIssue(t, second, sameDayNextUTCDate); got != id {
		t.Fatalf("second connection issued %+v, want %+v", got, id)
	}
	if got, err := second.IssueEligible(id.Member, "desktop-b", sameDayNextUTCDate); !errors.Is(err, ErrDenied) || got != (GrantID{}) {
		t.Fatalf("conflicting resource issued %+v, %v", got, err)
	}
	assertSQLiteEvents(t, second.sqlite.db, id, map[string]time.Time{"issued": at})
}

func TestSQLiteActiveRecoveryAndIdempotence(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	issued, redeemed := sqliteLocal(8, 0), sqliteLocal(12, 0).Add(123*time.Nanosecond)
	id := sqliteIssue(t, s, issued)
	start := sqliteRedeem(t, s, id, redeemed)
	if start.Deadline != redeemed.Add(30*time.Minute) {
		t.Fatalf("initial deadline = %v", start.Deadline)
	}
	closeSQLiteTest(t, s)

	s = openSQLiteTest(t, path)
	reconnect := redeemed.Add(11 * time.Minute)
	if !s.Admit(id, id.Member, id.Resource, reconnect) {
		t.Fatal("reopened active session denied")
	}
	want := start
	want.Remaining = 19 * time.Minute
	if got := sqliteStatus(t, s, id, reconnect); got != want {
		t.Fatalf("reopened status = %+v, want %+v", got, want)
	}
	if got := sqliteRedeem(t, s, id, reconnect); got != want {
		t.Fatalf("reopened redemption retry = %+v, want %+v", got, want)
	}
	for _, pair := range [][2]string{{"wrong member", id.Resource}, {id.Member, "wrong resource"}} {
		if s.Admit(id, pair[0], pair[1], reconnect) {
			t.Fatalf("admitted %q to %q", pair[0], pair[1])
		}
	}
	wrongID := id
	wrongID.Resource = "wrong resource"
	if s.Admit(wrongID, wrongID.Member, wrongID.Resource, reconnect) {
		t.Fatal("wrong resource in both the request and the grant ID was admitted")
	}
	assertSQLiteEvents(t, s.sqlite.db, id, map[string]time.Time{"issued": issued, "redeemed": redeemed})
}

func TestSQLiteTerminalRecovery(t *testing.T) {
	for _, tt := range []struct {
		name     string
		event    string
		terminal SessionState
	}{
		{"expiry", "session_expired", SessionExpired},
		{"forfeiture", "forfeited", SessionForfeited},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := sqlitePath(t)
			s := openSQLiteTest(t, path)
			at := sqliteLocal(11, 0)
			id := sqliteIssue(t, s, at)
			start := sqliteRedeem(t, s, id, at)
			ended := start.Deadline
			if tt.terminal == SessionForfeited {
				ended = at.Add(5 * time.Minute)
				got, err := s.Terminate(id, id.Member, id.Resource, ended)
				if err != nil || got.Session != SessionForfeited {
					t.Fatalf("termination = %+v, %v", got, err)
				}
			}
			closeSQLiteTest(t, s)

			s = openSQLiteTest(t, path)
			observed := ended.Add(time.Nanosecond)
			if s.Admit(id, id.Member, id.Resource, observed) {
				t.Fatal("admitted after terminal transition")
			}
			if tt.terminal == SessionExpired {
				ended = observed // first observation of expiry, after reopen
			}
			if got, err := s.Redeem(id, id.Member, id.Resource, observed); !errors.Is(err, ErrDenied) || got != (Status{}) {
				t.Fatalf("terminal redemption retry = %+v, %v", got, err)
			}
			want := start
			want.Session, want.Remaining = tt.terminal, 0
			if got, err := s.Terminate(id, id.Member, id.Resource, observed); err != nil || got != want {
				t.Fatalf("terminal status = %+v, %v; want %+v", got, err, want)
			}
			closeSQLiteTest(t, s)
			s = openSQLiteTest(t, path)
			if got := sqliteStatus(t, s, id, observed); got != want {
				t.Fatalf("stored terminal state = %+v, want %+v", got, want)
			}
			assertSQLiteEvents(t, s.sqlite.db, id, map[string]time.Time{"issued": at, "redeemed": at, tt.event: ended})
		})
	}
}

func TestSQLiteRollover(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	issued, midnight := sqliteLocal(23, 0), sqliteLocal(24, 0)
	id := sqliteIssue(t, s, issued)
	closeSQLiteTest(t, s)
	s = openSQLiteTest(t, path)
	if got, err := s.Redeem(id, id.Member, id.Resource, midnight); !errors.Is(err, ErrDenied) || got != (Status{}) {
		t.Fatalf("previous-day redemption = %+v, %v", got, err)
	}
	assertSQLiteEvents(t, s.sqlite.db, id, map[string]time.Time{"issued": issued, "grant_expired": midnight})
	next, err := s.IssueEligible(id.Member, "desktop-b", midnight)
	if err != nil || next.Day != (policy.Date{Year: 2024, Month: time.February, Day: 16}) {
		t.Fatalf("next-day issuance = %+v, %v", next, err)
	}
	closeSQLiteTest(t, s)
	s = openSQLiteTest(t, path)
	if got := sqliteStatus(t, s, id, midnight); got != (Status{Grant: GrantExpired, Session: SessionNone}) {
		t.Fatalf("previous-day status = %+v", got)
	}
	if s.Admit(id, id.Member, id.Resource, midnight) || s.Admit(next, next.Member, next.Resource, midnight) {
		t.Fatal("midnight granted access without fresh redemption")
	}
	if status := sqliteRedeem(t, s, next, midnight); status.Session != SessionActive || status.Remaining != 30*time.Minute {
		t.Fatalf("next-day redemption = %+v", status)
	}
}

func TestSQLiteCutoffPrecision(t *testing.T) {
	path := sqlitePath(t)
	s := openSQLiteTest(t, path)
	cutoff := sqliteLocal(19, 0)
	last := cutoff.Add(-time.Nanosecond)
	id := sqliteIssue(t, s, sqliteLocal(18, 0))
	lateID, err := s.IssueEligible("other-member", id.Resource, sqliteLocal(18, 0))
	if err != nil {
		t.Fatal(err)
	}
	start := sqliteRedeem(t, s, id, last)
	closeSQLiteTest(t, s)
	s = openSQLiteTest(t, path)
	if start.Remaining != time.Nanosecond || start.RedeemedAt != last || start.Deadline != cutoff {
		t.Fatalf("last-nanosecond start = %+v", start)
	}
	if got := sqliteStatus(t, s, id, last); got != start {
		t.Fatalf("last-nanosecond recovery = %+v, want %+v", got, start)
	}
	if !s.Admit(id, id.Member, id.Resource, last) || s.Admit(id, id.Member, id.Resource, cutoff) {
		t.Fatal("admission did not end at the cutoff nanosecond")
	}
	for _, at := range []time.Time{cutoff, cutoff.Add(time.Nanosecond)} {
		if got, err := s.Redeem(lateID, lateID.Member, lateID.Resource, at); !errors.Is(err, policy.ErrCutoffReached) || got != (Status{}) {
			t.Fatalf("redemption at %v = %+v, %v", at, got, err)
		}
	}

}

func TestSQLiteHistoricalTimezoneRecovery(t *testing.T) {
	// Kwajalein repeated the local date in 1969. Redemption in its first
	// occurrence still ends at the original cutoff, before the repeated hour.
	path := sqlitePath(t)
	p := sqlitePolicy(t, "Pacific/Kwajalein")
	cutoff := time.Date(1969, time.September, 30, 8, 0, 0, 0, time.UTC)
	redeemed := cutoff.Add(-time.Nanosecond)
	s := openTimedSQLite(t, path, p, redeemed)
	id := sqliteIssue(t, s, redeemed)
	start := sqliteRedeem(t, s, id, redeemed)
	closeSQLiteTest(t, s)
	s = openTimedSQLite(t, path, p, redeemed)
	if start.Deadline != cutoff || start.Remaining != time.Nanosecond ||
		sqliteStatus(t, s, id, redeemed) != start {
		t.Fatalf("historical cutoff or recovery changed the session: %+v", start)
	}
	if s.Admit(id, id.Member, id.Resource, cutoff.Add(6*time.Hour)) {
		t.Fatal("admitted during the repeated local date")
	}
}

func sqliteConcurrent(count int, run func(int)) {
	var workers sync.WaitGroup
	start := make(chan struct{})
	for i := range count {
		workers.Go(func() {
			<-start
			run(i)
		})
	}
	close(start)
	workers.Wait()
}

func TestSQLiteConcurrentIssuance(t *testing.T) {
	path := sqlitePath(t)
	stores := []*sqliteTimedStore{openSQLiteTest(t, path), openSQLiteTest(t, path), openSQLiteTest(t, path)}
	at := sqliteLocal(12, 0)
	resources := []string{sqliteResource, "desktop-b"}
	var results [48]struct {
		id  GrantID
		err error
	}
	sqliteConcurrent(len(results), func(i int) {
		results[i].id, results[i].err = stores[i%len(stores)].IssueEligible(sqliteMember, resources[i%len(resources)], at)
	})
	var winner GrantID
	for _, result := range results {
		if result.err == nil {
			winner = result.id
			break
		}
	}
	if winner == (GrantID{}) {
		t.Fatalf("no successful issuance: %v", results[0].err)
	}
	for i, result := range results {
		if resources[i%len(resources)] == winner.Resource {
			if result.err != nil || result.id != winner {
				t.Fatalf("matching issuance %d = %+v, %v; want %+v", i, result.id, result.err, winner)
			}
		} else if !errors.Is(result.err, ErrDenied) || result.id != (GrantID{}) {
			t.Fatalf("conflicting issuance %d = %+v, %v", i, result.id, result.err)
		}
	}
	var grants int
	if err := stores[0].sqlite.db.QueryRow("SELECT count(*) FROM grants").Scan(&grants); err != nil || grants != 1 {
		t.Fatalf("stored grants = %d, %v", grants, err)
	}
	assertSQLiteEvents(t, stores[0].sqlite.db, winner, map[string]time.Time{"issued": at})
}

func TestSQLiteConcurrentRedemption(t *testing.T) {
	path := sqlitePath(t)
	at := sqliteLocal(12, 0)
	observed := at
	source := clockFunc(func() (clock.Observation, error) {
		sample := syntheticSample(observed)
		observed = observed.Add(time.Second)
		return sample, nil
	})
	var stores []*DurableStore
	for range 3 {
		s, err := OpenSQLiteWithClock(path, sqlitePolicy(t, "America/New_York"), source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeSQLiteTest(t, s) })
		stores = append(stores, s)
	}
	if err := stores[0].RecoverClock(); err != nil {
		t.Fatal(err)
	}
	id, err := stores[0].IssueEligible(sqliteMember, sqliteResource)
	if err != nil {
		t.Fatal(err)
	}
	var results [48]struct {
		status Status
		err    error
	}
	redeemed := at.Add(2 * time.Second)
	sqliteConcurrent(len(results), func(i int) {
		results[i].status, results[i].err = stores[i%len(stores)].Redeem(id, id.Member, id.Resource)
	})
	final, err := stores[0].Status(id, id.Member, id.Resource)
	if err != nil || final.Grant != GrantRedeemed || final.Session != SessionActive ||
		final.RedeemedAt != redeemed || final.Deadline != redeemed.Add(30*time.Minute) ||
		final.Remaining != 30*time.Minute-time.Duration(len(results))*time.Second {
		t.Fatalf("wrong winning redemption = %+v, %v", final, err)
	}
	seen := make(map[time.Duration]bool)
	for i, result := range results {
		if result.err != nil || result.status.RedeemedAt != final.RedeemedAt || result.status.Deadline != final.Deadline ||
			result.status.Session != SessionActive || result.status.Remaining <= final.Remaining ||
			result.status.Remaining > 30*time.Minute || seen[result.status.Remaining] {
			t.Fatalf("redemption %d = %+v, %v", i, result.status, result.err)
		}
		seen[result.status.Remaining] = true
	}
	assertSQLiteEvents(t, stores[1].sqlite.db, id, map[string]time.Time{"issued": at.Add(time.Second), "redeemed": final.RedeemedAt})
}
