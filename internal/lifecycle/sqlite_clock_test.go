package lifecycle

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

const (
	secondBootID = "22222222-2222-4222-8222-222222222222"
	thirdBootID  = "33333333-3333-4333-8333-333333333333"
)

type fakeClock struct {
	mu     sync.Mutex
	sample clock.Observation
	err    error
}

func (f *fakeClock) Observe() (clock.Observation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sample, f.err
}

func (f *fakeClock) set(o clock.Observation, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sample, f.err = o, err
}

func (f *fakeClock) advance(boot, wall time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sample.BootBefore += boot
	f.sample.BootAfter += boot
	f.sample.Wall = f.sample.Wall.Add(wall)
}

func (f *fakeClock) reboot(id string, wall time.Time) {
	f.set(clock.Observation{BootID: id, Wall: wall, BootBefore: time.Second, BootAfter: time.Second}, nil)
}

func clockStore(t *testing.T, path, zone string, source clock.Source) *DurableStore {
	t.Helper()
	s, err := OpenSQLiteWithClock(path, sqlitePolicy(t, zone), source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSQLiteTest(t, s) })
	return s
}

func initializedClockStore(t *testing.T, at time.Time) (*DurableStore, *fakeClock, string) {
	t.Helper()
	f := &fakeClock{sample: syntheticSample(at)}
	path := sqlitePath(t)
	s := clockStore(t, path, "America/New_York", f)
	if err := s.RecoverClock(); err != nil {
		t.Fatal(err)
	}
	return s, f, path
}

func clockIssue(t *testing.T, s *DurableStore, member string) GrantID {
	t.Helper()
	id, err := s.IssueEligible(member, sqliteResource)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func clockRedeem(t *testing.T, s *DurableStore, id GrantID) Status {
	t.Helper()
	status, err := s.Redeem(id, id.Member, id.Resource)
	if err != nil || status.Session != SessionActive {
		t.Fatalf("redemption = %+v, %v", status, err)
	}
	return status
}

func assertClockReason(t *testing.T, s *DurableStore, reason faultReason, pending bool) {
	t.Helper()
	status, err := s.ClockStatus()
	if err != nil || !status.Locked || status.Pending != pending || status.FaultReason != string(reason) {
		t.Fatalf("clock status = %+v, %v; want lock for %s (pending %v)", status, err, reason, pending)
	}
}

func assertClockSQLCount(t *testing.T, s *DurableStore, query string, want int) {
	t.Helper()
	var count int
	if err := s.sqlite.db.QueryRow(query).Scan(&count); err != nil || count != want {
		t.Fatalf("count for %q = %d, %v; want %d", query, count, err, want)
	}
}

func assertForfeited(t *testing.T, s *DurableStore, id GrantID, initial Status) {
	t.Helper()
	want := initial
	want.Session, want.Remaining = SessionForfeited, 0
	if got, err := s.Inspect(id, id.Member, id.Resource); err != nil || got != want {
		t.Fatalf("persisted session = %+v, %v; want %+v", got, err, want)
	}
	if s.Admit(id, id.Member, id.Resource) {
		t.Fatal("admitted a forfeited reward")
	}
}

func TestSQLiteClockInitialization(t *testing.T) {
	f := &fakeClock{}
	s := clockStore(t, sqlitePath(t), "UTC", f)
	if status, err := s.ClockStatus(); err != nil || status != (ClockStatus{}) {
		t.Fatalf("fresh database clock status = %+v, %v", status, err)
	}
	at := sqliteLocal(12, 0)
	day, err := s.policy.CalendarDay(at)
	if err != nil {
		t.Fatal(err)
	}
	id := GrantID{Member: sqliteMember, Resource: sqliteResource, Day: day}
	if got, err := s.IssueEligible(id.Member, id.Resource); got != (GrantID{}) || !errors.Is(err, ErrClockUninitialized) {
		t.Fatalf("uninitialized issuance = %+v, %v", got, err)
	}
	if got, err := s.Redeem(id, id.Member, id.Resource); got != (Status{}) || !errors.Is(err, ErrClockUninitialized) ||
		s.Admit(id, id.Member, id.Resource) {
		t.Fatalf("uninitialized access = %+v, %v", got, err)
	}
	if err := s.RecoverClock(); !errors.Is(err, ErrClockObservation) {
		t.Fatalf("invalid baseline initialization = %v", err)
	}
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events", 0)
	f.set(syntheticSample(at), nil)
	if err := s.RecoverClock(); err != nil {
		t.Fatal(err)
	}
	if err := s.RecoverClock(); !errors.Is(err, ErrClockHealthy) {
		t.Fatalf("healthy reinitialization = %v", err)
	}
	if status, err := s.ClockStatus(); err != nil || status != (ClockStatus{Initialized: true}) {
		t.Fatalf("trusted database clock status = %+v, %v", status, err)
	}
	if actual := clockIssue(t, s, id.Member); actual != id {
		t.Fatalf("grant = %+v, want %+v", actual, id)
	}
	start := clockRedeem(t, s, id)
	f.advance(time.Minute, time.Minute)
	if got, err := s.Status(id, id.Member, id.Resource); err != nil || got.Deadline != start.Deadline ||
		got.Remaining != 29*time.Minute || !s.Admit(id, id.Member, id.Resource) {
		t.Fatalf("ordinary elapsed time = %+v, %v", got, err)
	}
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'initialized'", 1)
}

func TestSQLiteClockPolicyTimezones(t *testing.T) {
	at := time.Date(2024, 3, 10, 22, 50, 0, 0, time.UTC)
	for _, tt := range []struct {
		zone      string
		day       int
		allowance time.Duration
	}{
		{"America/New_York", 10, 10 * time.Minute},
		{"UTC", 10, 0},
		{"Asia/Tokyo", 11, 30 * time.Minute},
	} {
		t.Run(tt.zone, func(t *testing.T) {
			s := clockStore(t, sqlitePath(t), tt.zone, &fakeClock{sample: syntheticSample(at)})
			if err := s.RecoverClock(); err != nil {
				t.Fatal(err)
			}
			id := clockIssue(t, s, sqliteMember)
			got, err := s.Redeem(id, id.Member, id.Resource)
			if id.Day.Day != tt.day {
				t.Fatalf("policy-local day = %+v", id.Day)
			}
			if tt.allowance == 0 {
				if !errors.Is(err, policy.ErrCutoffReached) {
					t.Fatalf("UTC redemption after cutoff = %+v, %v", got, err)
				}
			} else if err != nil || got.Deadline != at.Add(tt.allowance) || got.Remaining != tt.allowance {
				t.Fatalf("timezone deadline = %+v, %v", got, err)
			}
		})
	}
}

func TestSQLiteClockDeviation(t *testing.T) {
	for _, tt := range []struct {
		name  string
		drift time.Duration
		fault bool
	}{
		{"positive inside", time.Second, false},
		{"negative inside", -time.Second, false},
		{"positive exactly", 2 * time.Second, false},
		{"negative exactly", -2 * time.Second, false},
		{"positive outside", 2*time.Second + time.Nanosecond, true},
		{"negative outside", -2*time.Second - time.Nanosecond, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, f, _ := initializedClockStore(t, sqliteLocal(10, 0))
			id := clockIssue(t, s, sqliteMember)
			start := clockRedeem(t, s, id)
			f.advance(time.Minute, time.Minute+tt.drift)
			err := s.CheckClock()
			if !tt.fault {
				if err != nil || !s.Admit(id, id.Member, id.Resource) {
					t.Fatalf("tolerated clock change denied: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrClockFault) {
				t.Fatalf("excessive clock change = %v", err)
			}
			assertClockReason(t, s, faultDrift, false)
			assertForfeited(t, s, id, start)
		})
	}
}

func TestSQLiteClockCumulativeDeviation(t *testing.T) {
	s, f, path := initializedClockStore(t, sqliteLocal(12, 0))
	id := clockIssue(t, s, sqliteMember)
	start := clockRedeem(t, s, id)
	for range 2 {
		f.advance(time.Second, 1800*time.Millisecond)
		if !s.Admit(id, id.Member, id.Resource) {
			t.Fatal("incremental adjustment inside tolerance was denied")
		}
	}
	if err := s.RecoverClock(); !errors.Is(err, ErrClockHealthy) {
		t.Fatalf("healthy baseline replacement = %v", err)
	}
	closeSQLiteTest(t, s)
	f.advance(time.Second, 1800*time.Millisecond)
	s = clockStore(t, path, "America/New_York", f)
	assertClockReason(t, s, faultDrift, false)
	assertForfeited(t, s, id, start)
}

func TestSQLiteClockImmutableElapsedDeadline(t *testing.T) {
	at := sqliteLocal(18, 50)
	s, f, path := initializedClockStore(t, at)
	id := clockIssue(t, s, sqliteMember)
	initial := clockRedeem(t, s, id)
	wantEnd := syntheticSample(at).BootBefore + 10*time.Minute
	readLimit := func(s *DurableStore) {
		t.Helper()
		var start, end time.Duration
		var bootID string
		err := s.sqlite.db.QueryRow("SELECT boot_id, boot_started, boot_deadline FROM grants").Scan(&bootID, &start, &end)
		if err != nil || bootID != syntheticBootID || end != wantEnd || end-start != 10*time.Minute {
			t.Fatalf("stored elapsed limit is inconsistent: start %v, end %v, %v", start, end, err)
		}
	}
	readLimit(s)
	if initial.Deadline != sqliteLocal(19, 0) {
		t.Fatalf("original wall deadline = %v", initial.Deadline)
	}
	_, err := s.sqlite.db.Exec("UPDATE grants SET session_state = 'expired', terminal_at = deadline, boot_deadline = boot_deadline + 1")
	var sqliteErr sqlite3.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.ExtendedCode != sqlite3.ErrConstraintTrigger {
		t.Fatalf("elapsed deadline update = %v", err)
	}
	f.advance(9*time.Minute, 9*time.Minute-2*time.Second)
	closeSQLiteTest(t, s)
	s = clockStore(t, path, "America/New_York", f)
	if retry := clockRedeem(t, s, id); retry.Deadline != initial.Deadline || retry.Remaining != time.Minute {
		t.Fatalf("tolerated rollback changed the original allowance: %+v", retry)
	}
	readLimit(s)
	f.advance(time.Minute, time.Minute)
	if s.Admit(id, id.Member, id.Resource) {
		t.Fatal("rollback extended access beyond the elapsed cutoff")
	}
	if persisted, err := s.Inspect(id, id.Member, id.Resource); err != nil ||
		persisted.Session != SessionExpired || persisted.Deadline != initial.Deadline {
		t.Fatalf("persisted elapsed expiry = %+v, %v", persisted, err)
	}
	assertClockSQLCount(t, s, "SELECT count(*) FROM lifecycle_events WHERE clock_terminal = 'elapsed'", 1)
	closeSQLiteTest(t, s)
	f.advance(time.Second, time.Second)
	s = clockStore(t, path, "America/New_York", f)
	if s.Admit(id, id.Member, id.Resource) {
		t.Fatal("elapsed expiry was not terminal after reopen")
	}
}

func TestSQLiteClockForwardAdjustment(t *testing.T) {
	s, f, _ := initializedClockStore(t, sqliteLocal(12, 0))
	id := clockIssue(t, s, sqliteMember)
	start := clockRedeem(t, s, id)
	f.advance(29*time.Minute+59*time.Second, 30*time.Minute)
	if s.Admit(id, id.Member, id.Resource) {
		t.Fatal("forward adjustment did not end access at the wall deadline")
	}
	f.advance(time.Millisecond, -time.Second+time.Millisecond)
	if s.Admit(id, id.Member, id.Resource) || s.CheckClock() != nil {
		t.Fatal("normal correction revived expiry or triggered lockdown")
	}
	if got, err := s.Status(id, id.Member, id.Resource); err != nil || got.Session != SessionExpired ||
		got.Deadline != start.Deadline {
		t.Fatalf("wall expiry = %+v, %v", got, err)
	}
}

func TestSQLiteClockSamplingBracket(t *testing.T) {
	at := sqliteLocal(18, 59)
	s, f, _ := initializedClockStore(t, at)
	id := clockIssue(t, s, sqliteMember)
	last := sqliteLocal(19, 0).Add(-time.Nanosecond)
	o := syntheticSample(last)
	o.BootAfter += 200 * time.Microsecond
	f.set(o, nil)
	if got, err := s.Redeem(id, id.Member, id.Resource); got != (Status{}) || !errors.Is(err, ErrDenied) {
		t.Fatalf("admitted an allowance exhausted within the sample: %+v, %v", got, err)
	}
	if got, err := s.Inspect(id, id.Member, id.Resource); got.Grant != GrantIssued || err != nil {
		t.Fatalf("expired bracket consumed the grant: %+v, %v", got, err)
	}
}

func TestSQLiteClockInvalidObservations(t *testing.T) {
	for _, tt := range []struct {
		name   string
		reason faultReason
		change func(*clock.Observation) error
	}{
		{"source failure", faultSource, func(*clock.Observation) error { return errors.New("synthetic source failure") }},
		{"invalid boot identifier", faultSample, func(o *clock.Observation) error { o.BootID = "invalid"; return nil }},
		{"invalid wall time", faultSample, func(o *clock.Observation) error { o.Wall = time.Time{}; return nil }},
		{"reversed bracket", faultSample, func(o *clock.Observation) error { o.BootBefore++; return nil }},
		{"wide bracket", faultSample, func(o *clock.Observation) error { o.BootAfter += 2 * time.Millisecond; return nil }},
		{"out of order", faultOrder, func(o *clock.Observation) error { o.BootBefore--; o.BootAfter--; return nil }},
		{"contradiction at same elapsed tick", faultOrder, func(o *clock.Observation) error { o.Wall = o.Wall.Add(time.Nanosecond); return nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			at := sqliteLocal(12, 0)
			s, f, path := initializedClockStore(t, at)
			id := clockIssue(t, s, sqliteMember)
			f.advance(time.Minute, time.Minute)
			start := clockRedeem(t, s, id)
			closeSQLiteTest(t, s)
			bad := syntheticSample(start.RedeemedAt)
			err := tt.change(&bad)
			f.set(bad, err)
			s = clockStore(t, path, "America/New_York", f)
			assertClockReason(t, s, tt.reason, false)
			assertForfeited(t, s, id, start)
			if tt.reason == faultSource || tt.reason == faultSample {
				assertClockSQLCount(t, s, "SELECT count(*) FROM lifecycle_events WHERE kind = 'forfeited' AND occurred_at IS NULL", 1)
			}
		})
	}
}

func TestSQLiteClockArithmeticAndMalformedState(t *testing.T) {
	t.Run("elapsed deadline overflow", func(t *testing.T) {
		o := syntheticSample(sqliteLocal(12, 0))
		o.BootBefore, o.BootAfter = math.MaxInt64, math.MaxInt64
		s := clockStore(t, sqlitePath(t), "America/New_York", &fakeClock{sample: o})
		if err := s.RecoverClock(); err != nil {
			t.Fatal(err)
		}
		id := clockIssue(t, s, sqliteMember)
		if got, err := s.Redeem(id, id.Member, id.Resource); got != (Status{}) || !errors.Is(err, ErrClockFault) {
			t.Fatalf("overflowing redemption = %+v, %v", got, err)
		}
		assertClockReason(t, s, faultTiming, false)
	})
	for _, tt := range []struct {
		name string
		sql  string
	}{
		{"missing singleton", "DELETE FROM clock_state"},
		{"detached audit head", "UPDATE clock_state SET event_id = NULL"},
		{"invalid nanoseconds", "UPDATE clock_state SET last_wall = x'8000000000000000FFFFFFFF'"},
		{"invalid stored boot id", "UPDATE clock_events SET boot_id = 'invalid!-1111-4111-8111-111111111111'"},
		{"last boottime inconsistent with baseline", "UPDATE clock_state SET last_boot_before = 0, last_boot_after = 0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _, _ := initializedClockStore(t, sqliteLocal(12, 0))
			id := clockIssue(t, s, sqliteMember)
			start := clockRedeem(t, s, id)
			if _, err := s.sqlite.db.Exec(tt.sql); err != nil {
				t.Fatal(err)
			}
			if s.Admit(id, id.Member, id.Resource) {
				t.Fatal("corrupt clock state admitted")
			}
			assertClockReason(t, s, faultState, false)
			assertForfeited(t, s, id, start)
		})
	}
	t.Run("persisted elapsed mismatch", func(t *testing.T) {
		s, f, _ := initializedClockStore(t, sqliteLocal(12, 0))
		id := clockIssue(t, s, sqliteMember)
		o, _ := f.Observe()
		_, err := s.sqlite.db.Exec(`UPDATE grants SET grant_state='redeemed', session_state='active',
			redeemed_at=?, deadline=?, boot_id=?, boot_started=?, boot_deadline=?`,
			encodeTime(o.Wall), encodeTime(o.Wall.Add(30*time.Minute)), o.BootID, o.BootBefore, o.BootBefore+31*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if s.Admit(id, id.Member, id.Resource) {
			t.Fatal("malformed persisted elapsed limit admitted")
		}
		assertClockReason(t, s, faultTiming, false)
	})
	t.Run("elapsed start inconsistent with the baseline", func(t *testing.T) {
		s, f, _ := initializedClockStore(t, sqliteLocal(12, 0))
		id := clockIssue(t, s, sqliteMember)
		o, _ := f.Observe()
		f.advance(time.Minute, time.Minute)
		shiftedStart := o.BootBefore + 10*time.Second
		_, err := s.sqlite.db.Exec(`UPDATE grants SET grant_state='redeemed', session_state='active',
			redeemed_at=?, deadline=?, boot_id=?, boot_started=?, boot_deadline=?`,
			encodeTime(o.Wall), encodeTime(o.Wall.Add(30*time.Minute)), o.BootID, shiftedStart, shiftedStart+30*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if s.Admit(id, id.Member, id.Resource) {
			t.Fatal("malformed persisted elapsed start admitted")
		}
		assertClockReason(t, s, faultTiming, false)
	})

}

func TestSQLiteClockLockdownAndRecovery(t *testing.T) {
	at := sqliteLocal(12, 0)
	s, f, path := initializedClockStore(t, at)
	first, second := clockIssue(t, s, "first"), clockIssue(t, s, "second")
	firstStart, secondStart := clockRedeem(t, s, first), clockRedeem(t, s, second)
	unredeemed := clockIssue(t, s, "unredeemed")
	f.advance(time.Minute, time.Minute-5*time.Second)
	if s.Admit(first, first.Member, first.Resource) {
		t.Fatal("rollback admitted an active reward")
	}
	assertClockReason(t, s, faultDrift, false)
	assertForfeited(t, s, first, firstStart)
	assertForfeited(t, s, second, secondStart)
	if status, err := s.Terminate(first, first.Member, first.Resource); err != nil || status.Session != SessionForfeited {
		t.Fatalf("safe terminal lookup during lockdown: %+v, %v", status, err)
	}
	if id, err := s.IssueEligible("new member", sqliteResource); id != (GrantID{}) || !errors.Is(err, ErrClockFault) {
		t.Fatalf("issuance during lockdown: %+v, %v", id, err)
	}
	if status, err := s.Redeem(unredeemed, unredeemed.Member, unredeemed.Resource); status != (Status{}) ||
		!errors.Is(err, ErrClockFault) {
		t.Fatalf("redemption during lockdown: %+v, %v", status, err)
	}
	if status, err := s.Inspect(unredeemed, unredeemed.Member, unredeemed.Resource); err != nil ||
		status != (Status{Grant: GrantIssued, Session: SessionNone}) {
		t.Fatalf("unredeemed grant changed during fault: %+v, %v", status, err)
	}
	closeSQLiteTest(t, s)
	f.advance(time.Minute, time.Minute+25*time.Second)
	s = clockStore(t, path, "America/New_York", f)
	assertClockReason(t, s, faultDrift, false)
	if err := s.CheckClock(); !errors.Is(err, ErrClockFault) {
		t.Fatalf("repeat observation = %v", err)
	}
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 1)
	assertClockSQLCount(t, s, "SELECT count(*) FROM lifecycle_events WHERE clock_terminal = 'clock_fault'", 2)
	faultTime := at.Add(time.Minute - 5*time.Second)
	assertSQLiteEvents(t, s.sqlite.db, first, map[string]time.Time{"issued": at, "redeemed": at, "forfeited": faultTime})
	assertSQLiteEvents(t, s.sqlite.db, second, map[string]time.Time{"issued": at, "redeemed": at, "forfeited": faultTime})
	corrected, _ := f.Observe()
	stale := corrected
	stale.BootBefore, stale.BootAfter = 0, 0
	f.set(stale, nil)
	if err := s.RecoverClock(); !errors.Is(err, ErrClockObservation) {
		t.Fatalf("out-of-order recovery = %v", err)
	}
	f.set(corrected, errors.New("synthetic recovery read error"))
	if err := s.RecoverClock(); !errors.Is(err, ErrClockObservation) {
		t.Fatalf("invalid recovery = %v", err)
	}
	assertClockReason(t, s, faultDrift, false)
	f.set(corrected, nil)
	if err := s.RecoverClock(); err != nil {
		t.Fatal(err)
	}
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'recovered'", 1)
	assertClockSQLCount(t, s, "SELECT count(*) FROM grants", 3)
	assertForfeited(t, s, first, firstStart)
	assertForfeited(t, s, second, secondStart)
	if status, err := s.Redeem(first, first.Member, first.Resource); status != (Status{}) || !errors.Is(err, ErrDenied) {
		t.Fatalf("recovery allowed forfeited redemption: %+v, %v", status, err)
	}
	if id, err := s.IssueEligible(first.Member, "replacement"); id != (GrantID{}) || !errors.Is(err, ErrDenied) {
		t.Fatalf("recovery reset eligibility: %+v, %v", id, err)
	}
	f.advance(time.Minute, time.Minute)
	if got := clockRedeem(t, s, unredeemed); got.RedeemedAt != corrected.Wall.Add(time.Minute) || got.Remaining != 30*time.Minute {
		t.Fatalf("original same-day grant after recovery = %+v", got)
	}
	assertClockSQLCount(t, s, "SELECT count(*) FROM grants", 3)
}

func TestSQLiteClockRecoveryGrantBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name string
		at   time.Time
		want error
	}{
		{"at cutoff", sqliteLocal(19, 0), policy.ErrCutoffReached},
		{"after cutoff", sqliteLocal(19, 1), policy.ErrCutoffReached},
		{"previous day", sqliteLocal(24, 0), ErrDenied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, f, _ := initializedClockStore(t, sqliteLocal(18, 0))
			id := clockIssue(t, s, sqliteMember)
			f.reboot(secondBootID, tt.at)
			if err := s.CheckClock(); !errors.Is(err, ErrClockFault) {
				t.Fatalf("reboot detection = %v", err)
			}
			if err := s.RecoverClock(); err != nil {
				t.Fatal(err)
			}
			if got, err := s.Redeem(id, id.Member, id.Resource); got != (Status{}) || !errors.Is(err, tt.want) {
				t.Fatalf("redemption after recovery = %+v, %v", got, err)
			}
			assertClockSQLCount(t, s, "SELECT count(*) FROM grants", 1)
			assertClockSQLCount(t, s, "SELECT count(*) FROM lifecycle_events WHERE kind = 'redeemed'", 0)
		})
	}
}

func TestSQLiteClockReboot(t *testing.T) {
	at := sqliteLocal(12, 0)
	s, f, path := initializedClockStore(t, at)
	id := clockIssue(t, s, sqliteMember)
	start := clockRedeem(t, s, id)
	// Even a reboot with a wall timestamp before redemption forfeits the
	// session and retains that genuine observation in the audit log.
	f.reboot(secondBootID, at.Add(-time.Minute))
	closeSQLiteTest(t, s)
	s = clockStore(t, path, "America/New_York", f)
	assertClockReason(t, s, faultBoot, false)
	assertForfeited(t, s, id, start)
	assertSQLiteEvents(t, s.sqlite.db, id, map[string]time.Time{
		"issued": at, "redeemed": at, "forfeited": at.Add(-time.Minute),
	})
	closeSQLiteTest(t, s)
	f.reboot(thirdBootID, at.Add(time.Minute))
	s = clockStore(t, path, "America/New_York", f)
	assertClockReason(t, s, faultBoot, false)
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 1)
	if err := s.RecoverClock(); err != nil {
		t.Fatal(err)
	}
	assertForfeited(t, s, id, start)
	if err := s.CheckClock(); err != nil {
		t.Fatalf("replacement boot baseline = %v", err)
	}
	f.reboot(secondBootID, at.Add(2*time.Minute))
	if err := s.RecoverClock(); !errors.Is(err, ErrClockFault) {
		t.Fatalf("recovery must first record a new reboot: %v", err)
	}
	assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 2)
}

func TestSQLiteClockSimulatedSuspend(t *testing.T) {
	for _, tt := range []struct {
		name  string
		boot  time.Duration
		wall  time.Duration
		state SessionState
	}{
		{"before expiry", 15 * time.Minute, 15 * time.Minute, SessionActive},
		{"expires during sleep", 31 * time.Minute, 31 * time.Minute, SessionExpired},
		{"unexpected rollback", 31 * time.Minute, 30*time.Minute + 57*time.Second, SessionForfeited},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, f, _ := initializedClockStore(t, sqliteLocal(12, 0))
			id := clockIssue(t, s, sqliteMember)
			start := clockRedeem(t, s, id)
			// No service calls run during the simulated suspend. Both kernel
			// clocks used by the store advance through that interval.
			f.advance(tt.boot, tt.wall)
			admitted := s.Admit(id, id.Member, id.Resource)
			if admitted != (tt.state == SessionActive) {
				t.Fatalf("admission %v after resume for session state %s", admitted, tt.state)
			}
			if tt.state == SessionForfeited {
				assertClockReason(t, s, faultDrift, false)
				assertForfeited(t, s, id, start)
				return
			}
			status, err := s.Status(id, id.Member, id.Resource)
			if err != nil || status.Session != tt.state || status.Deadline != start.Deadline ||
				status.Remaining != max(0, 30*time.Minute-tt.boot) {
				t.Fatalf("resumed session = %+v, %v", status, err)
			}
			assertClockSQLCount(t, s, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
		})
	}
}

func TestSQLiteClockFaultStorageFailure(t *testing.T) {
	for _, mode := range []string{"statement", "commit"} {
		t.Run(mode, func(t *testing.T) {
			at := sqliteLocal(12, 0)
			s, f, path := initializedClockStore(t, at)
			second := clockStore(t, path, "America/New_York", f)
			firstID, secondID := clockIssue(t, s, "first"), clockIssue(t, s, "second")
			firstStart, secondStart := clockRedeem(t, s, firstID), clockRedeem(t, s, secondID)
			if mode == "statement" {
				// Fail on the second forfeiture so the test detects a partial update.
				_, err := s.sqlite.db.Exec(`CREATE TEMP TRIGGER reject_fault BEFORE INSERT ON main.lifecycle_events
					WHEN NEW.kind = 'forfeited' AND NEW.member = 'second'
					BEGIN SELECT RAISE(ABORT, 'injected fault write failure'); END`)
				if err != nil {
					t.Fatal(err)
				}
			} else {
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
			}
			f.advance(time.Minute, time.Minute+3*time.Second)
			got, err := s.Status(firstID, firstID.Member, firstID.Resource)
			if got != (Status{}) || !errors.Is(err, ErrStorage) {
				t.Fatalf("authorization during failed fault transaction: %+v, %v", got, err)
			}
			assertClockReason(t, second, faultDrift, true)
			assertClockSQLCount(t, second, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
			assertClockSQLCount(t, second, "SELECT count(*) FROM lifecycle_events WHERE kind = 'forfeited'", 0)
			assertClockSQLCount(t, second, "SELECT count(*) FROM grants WHERE session_state = 'active'", 2)
			if mode == "statement" {
				f.advance(time.Minute, time.Minute-3*time.Second)
				if second.Admit(firstID, firstID.Member, firstID.Resource) {
					t.Fatal("a second connection admitted while the fault was pending")
				}
				assertClockReason(t, second, faultDrift, false)
			}
			closeSQLiteTest(t, s)
			closeSQLiteTest(t, second)
			// Correcting the clock or reopening the last handle in this process
			// must not lose a detected fault that has not reached disk.
			if mode == "commit" {
				f.advance(time.Minute, time.Minute-3*time.Second)
			}
			second = clockStore(t, path, "America/New_York", f)
			assertClockReason(t, second, faultDrift, false)
			assertForfeited(t, second, firstID, firstStart)
			assertForfeited(t, second, secondID, secondStart)
			assertClockSQLCount(t, second, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 1)
		})
	}
}

func TestSQLiteConcurrentClockFaultAndAuthorization(t *testing.T) {
	for _, tt := range []struct {
		name   string
		redeem bool
	}{
		{"redemption", true},
		{"admission", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			at := sqliteLocal(12, 0)
			first, goodClock, path := initializedClockStore(t, at)
			badClock := &fakeClock{sample: syntheticSample(at)}
			second := clockStore(t, path, "America/New_York", badClock)
			id := clockIssue(t, first, sqliteMember)
			if !tt.redeem {
				clockRedeem(t, first, id)
			}
			goodClock.advance(10*time.Second, 10*time.Second)
			badClock.advance(11*time.Second, 15*time.Second)
			var opStatus Status
			var opErr, faultErr error
			var admitted bool
			sqliteConcurrent(2, func(i int) {
				if i == 1 {
					faultErr = second.CheckClock()
				} else if tt.redeem {
					opStatus, opErr = first.Redeem(id, id.Member, id.Resource)
				} else {
					admitted = first.Admit(id, id.Member, id.Resource)
				}
			})
			if !errors.Is(faultErr, ErrClockFault) {
				t.Fatalf("fault transaction = %v", faultErr)
			}
			if tt.redeem && (opErr == nil && opStatus.Session != SessionActive ||
				opErr != nil && (!errors.Is(opErr, ErrClockFault) || opStatus != (Status{}))) {
				t.Fatalf("concurrent operation = %+v, %v", opStatus, opErr)
			}
			if admitted {
				// The successful admission must have sampled before the fault.
				var wall []byte
				if err := second.sqlite.db.QueryRow("SELECT wall FROM clock_events WHERE kind = 'fault'").Scan(&wall); err != nil {
					t.Fatal(err)
				}
				var faultAt time.Time
				if err := decodeTime(wall, &faultAt); err != nil || !faultAt.Equal(at.Add(15*time.Second)) {
					t.Fatalf("fault did not follow the authorized sample: %v, %v", faultAt, err)
				}
			}
			if first.Admit(id, id.Member, id.Resource) {
				t.Fatal("admitted after concurrent fault committed")
			}
			persisted, err := first.Inspect(id, id.Member, id.Resource)
			expected := SessionForfeited
			if tt.redeem && opErr != nil {
				expected = SessionNone
			}
			if err != nil || persisted.Session != expected {
				t.Fatalf("concurrent persisted state = %+v, %v; want %s", persisted, err, expected)
			}
			assertClockSQLCount(t, second, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 1)
		})
	}
}

func TestSQLiteConcurrentClockRecoveryAndAuthorization(t *testing.T) {
	at := sqliteLocal(12, 0)
	admin, f, path := initializedClockStore(t, at)
	member := clockStore(t, path, "America/New_York", f)
	old, id := clockIssue(t, admin, "forfeited"), clockIssue(t, admin, "unredeemed")
	oldStart := clockRedeem(t, admin, old)
	f.advance(time.Minute, time.Minute+4*time.Second)
	if err := admin.CheckClock(); !errors.Is(err, ErrClockFault) {
		t.Fatalf("failed to set up lockdown: %v", err)
	}
	f.advance(time.Minute, time.Minute-4*time.Second)
	var status Status
	var recoveryErr, redeemErr error
	sqliteConcurrent(2, func(i int) {
		if i == 0 {
			recoveryErr = admin.RecoverClock()
		} else {
			status, redeemErr = member.Redeem(id, id.Member, id.Resource)
		}
	})
	if recoveryErr != nil {
		t.Fatal(recoveryErr)
	}
	if redeemErr == nil && status.Session != SessionActive ||
		redeemErr != nil && (!errors.Is(redeemErr, ErrClockFault) || status != (Status{})) {
		t.Fatalf("redemption racing recovery = %+v, %v", status, redeemErr)
	}
	clockRedeem(t, member, id)
	assertForfeited(t, member, old, oldStart)
	assertClockSQLCount(t, member, "SELECT count(*) FROM clock_events WHERE kind = 'recovered'", 1)
}

func TestSQLiteClockStatusDoesNotRewriteSameObservation(t *testing.T) {
	s, _, _ := initializedClockStore(t, sqliteLocal(12, 0))
	id := clockIssue(t, s, sqliteMember)
	clockRedeem(t, s, id)
	changes := func() int {
		t.Helper()
		var count int
		if err := s.sqlite.db.QueryRow("SELECT total_changes()").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	start := changes()
	if _, err := s.Status(id, id.Member, id.Resource); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClockStatus(); err != nil {
		t.Fatal(err)
	}
	if after := changes(); after != start {
		t.Fatalf("unchanged observations made %d database writes", after-start)
	}
}

func TestSQLiteClockWallHighWater(t *testing.T) {
	t.Run("status never regains remaining time", func(t *testing.T) {
		at := sqliteLocal(12, 0)
		s, f, _ := initializedClockStore(t, at)
		id := clockIssue(t, s, sqliteMember)
		clockRedeem(t, s, id)
		f.advance(time.Minute, time.Minute+2*time.Second)
		earlier, err := s.Status(id, id.Member, id.Resource)
		if err != nil || earlier.Remaining != 28*time.Minute+58*time.Second {
			t.Fatalf("forward adjustment status = %+v, %v", earlier, err)
		}
		f.advance(time.Millisecond, -2*time.Second+time.Millisecond)
		if got, err := s.Status(id, id.Member, id.Resource); err != nil || got.Remaining != earlier.Remaining {
			t.Fatalf("rollback returned remaining time: %+v, %v", got, err)
		}
	})
	t.Run("observed cutoff stays closed across reopen", func(t *testing.T) {
		at := sqliteLocal(18, 50)
		s, f, path := initializedClockStore(t, at)
		active := clockIssue(t, s, "active")
		issued := clockIssue(t, s, "unredeemed")
		start := clockRedeem(t, s, active)
		f.advance(9*time.Minute+59*time.Second, 10*time.Minute)
		if err := s.CheckClock(); err != nil {
			t.Fatal(err)
		}
		closeSQLiteTest(t, s)
		f.advance(time.Millisecond, -time.Second+time.Millisecond)
		s = clockStore(t, path, "America/New_York", f)
		if s.Admit(active, active.Member, active.Resource) {
			t.Fatal("earlier clock reading reopened an observed wall deadline")
		}
		if got, err := s.Status(active, active.Member, active.Resource); err != nil ||
			got.Session != SessionExpired || got.Deadline != start.Deadline {
			t.Fatalf("wall expiry after rollback = %+v, %v", got, err)
		}
		if got, err := s.Redeem(issued, issued.Member, issued.Resource); got != (Status{}) ||
			!errors.Is(err, policy.ErrCutoffReached) {
			t.Fatalf("rollback reopened cutoff: %+v, %v", got, err)
		}
	})
}
