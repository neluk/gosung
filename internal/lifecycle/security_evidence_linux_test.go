package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gosung/internal/clock"
)

func readServiceEvidence(t *testing.T, s *Service) evidenceRecord {
	t.Helper()
	record, _, err := s.evidence.read()
	if err != nil || record.Sequence == 0 {
		t.Fatalf("read protected evidence: %+v, %v", record, err)
	}
	return record
}

func TestSecurityEvidencePrecedesObservationAndCommit(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	id := serviceIssue(t, s, "subject")
	before := readServiceEvidence(t, s)
	var observed, committed bool
	s.store.sqlite.clock = testClockFunc(func() (clock.Observation, error) {
		record := readServiceEvidence(t, s)
		if record.State != evidencePending || record.Intent != before.Sequence+1 || record.Operation != "authorize" {
			t.Errorf("clock sampled before durable intent: %+v", record)
		}
		observed = true
		return f.Observe()
	})
	serviceCommitHook(t, s, func() int {
		record := readServiceEvidence(t, s)
		if !observed || record.State != evidencePending || record.Intent != before.Sequence+1 {
			t.Errorf("primary commit without matching pending intent: %+v", record)
		}
		committed = true
		return 0
	})
	original := serviceRedeem(t, s, id)
	after := readServiceEvidence(t, s)
	if !observed || !committed || after.State != evidenceSettled || after.Intent != before.Sequence+1 ||
		after.Sequence != before.Sequence+2 || after.BlockedBy.Sequence != 0 {
		t.Fatalf("authorization returned without durable completion: %+v", after)
	}
	s.store.sqlite.clock = f
	serviceCommitHook(t, s, nil)
	retry := serviceRedeem(t, s, id)
	if retry != original {
		t.Fatalf("redemption retry changed immutable timing: %+v, want %+v", retry, original)
	}

	// Competing calls share the same operation serializer and directory lock.
	sequence := readServiceEvidence(t, s).Sequence
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if !s.Admit(id, id.Member, id.Resource) {
				t.Error("serialized admission denied")
			}
		})
	}
	wg.Wait()
	if after := readServiceEvidence(t, s); after.Sequence != sequence+8 || after.State != evidenceSettled {
		t.Fatalf("concurrent operations lost evidence: %+v", after)
	}
}

func TestSecurityEvidenceArmFailureSkipsObservation(t *testing.T) {
	path := servicePath(t)
	s := readyService(t, path, serviceClock())
	id := serviceIssue(t, s, "subject")
	stage := path + ".evidence-next"
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	s.store.sqlite.clock = testClockFunc(func() (clock.Observation, error) {
		t.Error("clock sampled after evidence arm failed")
		return clock.Observation{}, errors.New("unexpected observation")
	})
	status, err := s.Redeem(id, id.Member, id.Resource)
	if status != (Status{}) || !errors.Is(err, errSecurityEvidence) {
		t.Fatalf("redemption after arm failure = %+v, %v", status, err)
	}
	assertServiceDenied(t, s, id)
	assertClockSQLCount(t, s.store, "SELECT count(*) FROM lifecycle_events WHERE kind = 'redeemed'", 0)
	assertSafety(t, s, safetyRunning)
	if err := s.RecoverBy(0); !errors.Is(err, errSecurityEvidence) {
		t.Fatalf("recovery accepted invalid evidence: %v", err)
	}
}

func TestSecurityEvidenceFaultBeforeSQLite(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	s := readyService(t, path, f)
	id := serviceIssue(t, s, "subject")
	original := serviceRedeem(t, s, id)
	f.advance(time.Minute, time.Minute+3*time.Second)
	checkedCommit := false
	serviceCommitHook(t, s, func() int {
		record := readServiceEvidence(t, s)
		if record.State != evidenceFaulted || record.Reason != "clock:"+string(faultDrift) {
			t.Errorf("fault transaction reached commit before independent evidence: %+v", record)
		}
		checkedCommit = true
		return 0
	})
	if status, err := s.Status(id, id.Member, id.Resource); status != (Status{}) || !errors.Is(err, ErrClockFault) {
		t.Fatalf("clock fault status = %+v, %v", status, err)
	}
	if !checkedCommit {
		t.Fatal("fault transaction never committed")
	}
	serviceCommitHook(t, s, nil)
	assertSafety(t, s, safetyFaulted)
	assertForfeited(t, s.store, id, original)
	durable := readServiceEvidence(t, s)
	if status := s.Diagnostics(); status.State != "LOCKED" || !status.Clock.Locked {
		t.Fatalf("fault diagnostics = %+v", status)
	}
	if readServiceEvidence(t, s).BlockedBy.Sequence != durable.Sequence {
		t.Fatal("diagnostics masked the previous fault")
	}
	if err := s.RecoverBy(0); err != nil {
		t.Fatal(err)
	}
	cleared := readServiceEvidence(t, s)
	if cleared.BlockedBy.Sequence != 0 || cleared.Cleared.Sequence != durable.Sequence ||
		cleared.Cleared.Reason != "clock:"+string(faultDrift) {
		t.Fatalf("trusted clearance did not link to its fault: %+v", cleared)
	}
	assertForfeited(t, s.store, id, original)
}

func TestSecurityEvidenceRejectedOnOpen(t *testing.T) {
	for _, kind := range []string{"missing record", "missing head", "missing pair", "malformed record", "stale record",
		"stale head", "foreign pair", "public file", "symlink", "hardlink", "oversized record"} {
		t.Run(kind, func(t *testing.T) {
			path := servicePath(t)
			f := serviceClock()
			s := readyService(t, path, f)
			recordPath, headPath := path+".evidence", path+".evidence-head"
			oldRecord, oldHead := evidenceBytes(t, recordPath), evidenceBytes(t, headPath)
			if err := s.Shutdown(context.Background(), syntheticQuiesced); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "missing record":
				err = os.Remove(recordPath)
			case "missing head":
				err = os.Remove(headPath)
			case "missing pair":
				err = errors.Join(os.Remove(recordPath), os.Remove(headPath))
			case "malformed record":
				err = os.WriteFile(recordPath, []byte("{broken"), 0600)
			case "stale record":
				err = os.WriteFile(recordPath, oldRecord, 0600)
			case "stale head":
				err = os.WriteFile(headPath, oldHead, 0600)
			case "foreign pair":
				other := servicePath(t)
				readyService(t, other, f)
				err = errors.Join(os.WriteFile(recordPath, evidenceBytes(t, other+".evidence"), 0600),
					os.WriteFile(headPath, evidenceBytes(t, other+".evidence-head"), 0600))
			case "public file":
				err = os.Chmod(recordPath, 0644)
			case "symlink":
				moved := recordPath + ".moved"
				if err := os.Rename(recordPath, moved); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(filepath.Base(moved), recordPath)
			case "hardlink":
				err = os.Link(recordPath, recordPath+".link")
			case "oversized record":
				err = os.WriteFile(recordPath, []byte(strings.Repeat(" ", evidenceLimit+1)), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			assertEvidenceOpenDenied(t, path)
		})
	}
}

func evidenceBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertEvidenceOpenDenied(t *testing.T, path string) {
	t.Helper()
	source := testClockFunc(func() (clock.Observation, error) {
		t.Error("startup sampled the clock with invalid evidence")
		return clock.Observation{}, errors.New("unexpected observation")
	})
	s, err := openService(path, sqlitePolicy(t, "America/New_York"), source, false)
	if s != nil || !errors.Is(err, ErrStorage) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("opened with invalid evidence: %p, %v", s, err)
	}
}

func TestSecurityEvidenceCrashAtPublicationBoundaries(t *testing.T) {
	for _, mode := range []string{"evidence-intent-head", "evidence-outcome-head"} {
		t.Run(mode, func(t *testing.T) {
			path := servicePath(t)
			crashServiceChild(t, path, mode)
			assertEvidenceOpenDenied(t, path)

			raw := rawServiceDB(t, path)
			var events int
			if err := raw.QueryRow("SELECT count(*) FROM lifecycle_events WHERE kind = 'redeemed'").Scan(&events); err != nil {
				t.Fatal(err)
			}
			if (mode == "evidence-intent-head" && events != 0) || (mode == "evidence-outcome-head" && events != 1) {
				t.Fatalf("unexpected primary commit count at %s: %d", mode, events)
			}
			if mode == "evidence-outcome-head" {
				var redeemed, deadline []byte
				if err := raw.QueryRow("SELECT redeemed_at, deadline FROM grants WHERE member = 'subject'").
					Scan(&redeemed, &deadline); err != nil {
					t.Fatal(err)
				}
				at := sqliteLocal(12, 0)
				var gotStart, gotEnd time.Time
				if decodeTime(redeemed, &gotStart) != nil || decodeTime(deadline, &gotEnd) != nil ||
					!gotStart.Equal(at) || !gotEnd.Equal(at.Add(30*time.Minute)) {
					t.Fatalf("interrupted outcome changed the durable deadline: %s to %s", gotStart, gotEnd)
				}
			}
		})
	}
}

func TestSecurityEvidenceCrashAfterFaultDetection(t *testing.T) {
	for _, mode := range []string{"evidence-confirmed-fault", "evidence-fault-write", "evidence-before-fault-write", "evidence-settled-crash"} {
		t.Run(mode, func(t *testing.T) {
			path := servicePath(t)
			crashServiceChild(t, path, mode)
			var previous evidenceRecord
			if err := json.Unmarshal(evidenceBytes(t, path+".evidence"), &previous); err != nil {
				t.Fatal(err)
			}
			want := evidencePending
			switch mode {
			case "evidence-confirmed-fault":
				want = evidenceFaulted
			case "evidence-settled-crash":
				want = evidenceSettled
			}
			if previous.State != want {
				t.Fatalf("crash evidence state = %s, want %s", previous.State, want)
			}
			if want == evidenceFaulted && previous.Reason != "clock:"+string(faultDrift) {
				t.Fatalf("independent fault reason = %q", previous.Reason)
			}
			s := openTestService(t, path, serviceClock(), false, ErrServiceLocked)
			assertSafety(t, s, safetyFaulted)
			assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
			blocker := readServiceEvidence(t, s).BlockedBy
			if (want == evidenceSettled && blocker.Sequence != 0) || (want != evidenceSettled && blocker.Sequence != previous.Sequence) {
				t.Fatalf("restart classified previous %s evidence as %+v", want, blocker)
			}
			at := sqliteLocal(12, 0)
			day, err := s.store.policy.CalendarDay(at)
			if err != nil {
				t.Fatal(err)
			}
			active := GrantID{Member: "subject", Resource: sqliteResource, Day: day}
			original := Status{Grant: GrantRedeemed, Session: SessionActive, RedeemedAt: at, Deadline: at.Add(30 * time.Minute)}
			assertServiceDenied(t, s, active)
			assertForfeited(t, s.store, active, original)
			if err := s.RecoverBy(0); err != nil {
				t.Fatal(err)
			}
			resolved := readServiceEvidence(t, s)
			if resolved.BlockedBy.Sequence != 0 || resolved.Cleared != blocker {
				t.Fatalf("trusted clearance lost evidence linkage: %+v", resolved)
			}
			assertForfeited(t, s.store, active, original)
			if _, err := s.IssueEligible(active.Member, "another resource"); !errors.Is(err, ErrDenied) {
				t.Fatalf("clearance restored the consumed reward: %v", err)
			}
		})
	}
}

func TestSecurityEvidencePendingBlocksCleanRestart(t *testing.T) {
	path := servicePath(t)
	crashServiceChild(t, path, "evidence-clean-pending")
	sampled := false
	f := serviceClock()
	source := testClockFunc(func() (clock.Observation, error) {
		sampled = true
		return f.Observe()
	})
	s := openTestService(t, path, source, false, ErrServiceLocked)
	if sampled {
		t.Fatal("startup sampled the clock despite the unresolved predecessor")
	}
	assertSafety(t, s, safetyFaulted)
	if record := readServiceEvidence(t, s); record.BlockedBy.Reason != "unresolved" {
		t.Fatalf("startup lost the unresolved predecessor: %+v", record)
	}
	if err := s.RecoverBy(0); err != nil || !sampled {
		t.Fatalf("trusted clearance = %v, sampled = %v", err, sampled)
	}
}

func TestSecurityEvidenceRetainsDiagnosedFaultOverOlderAmbiguity(t *testing.T) {
	path, f := servicePath(t), serviceClock()
	old := readyService(t, path, f)
	if err := old.evidence.begin("authorize"); err != nil {
		t.Fatal(err)
	}
	closeFixture(t, old)
	crashServiceChild(t, path, "evidence-startup-fault-with-blocker")
	writeFixture(t, path, []byte(strings.Repeat("damaged", 512)))
	p := sqlitePolicy(t, "America/New_York")
	boot := bootFixture(f, sqliteLocal(12, 15))
	for attempt := 0; attempt < 2; attempt++ {
		s, err := OpenServiceWithBootRecovery(context.Background(), path, p, f, boot, rejectUnexpectedVerifier(t))
		if s != nil || !errors.Is(err, ErrStorage) {
			t.Fatalf("attempt %d recovered with unresolved fault: %p, %v", attempt, s, err)
		}
		var record evidenceRecord
		if err := json.Unmarshal(evidenceBytes(t, path+evidenceSuffix), &record); err != nil {
			t.Fatal(err)
		}
		if record.BlockedBy.Reason != "clock:"+string(faultDrift) {
			t.Fatalf("attempt %d dropped the diagnosed clock fault: %+v", attempt, record.BlockedBy)
		}
	}
}

func runEvidenceCrashChild(t *testing.T, path, mode string, waitForKill func()) {
	f := serviceClock()
	if mode == "evidence-startup-fault-with-blocker" {
		sampled := false
		source := testClockFunc(func() (clock.Observation, error) {
			sampled = true
			return f.Observe()
		})
		s, err := prepareService(path, sqlitePolicy(t, "America/New_York"), source, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		serviceCommitHook(t, s, func() int {
			if sampled {
				return 1
			}
			return 0
		})
		f.advance(time.Minute, time.Minute+3*time.Second)
		if err := s.start(); !errors.Is(err, ErrStorage) {
			t.Fatalf("startup clock fault commit = %v", err)
		}
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind='fault'", 0)
		record := readServiceEvidence(t, s)
		if record.State != evidenceFaulted || record.Reason != "clock:"+string(faultDrift) ||
			record.BlockedBy.Reason != "unresolved" {
			t.Fatalf("fixture did not record a newer clock fault: %+v", record)
		}
		waitForKill()
		return
	}
	s := readyService(t, path, f)
	id := serviceIssue(t, s, "subject")
	replace := s.evidence.replaceFile
	headPath := s.evidence.base + ".evidence-head"
	switch mode {
	case "evidence-clean-pending":
		serviceRedeem(t, s, id)
		if err := s.Shutdown(context.Background(), syntheticQuiesced); err != nil {
			t.Fatal(err)
		}
		s, err := prepareService(path, sqlitePolicy(t, "America/New_York"), f, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		assertSafety(t, s, safetyClean)
		if err := s.evidence.begin("startup"); err != nil {
			t.Fatal(err)
		}
		waitForKill()
	case "evidence-intent-head", "evidence-outcome-head":
		headWrites := 0
		s.evidence.replaceFile = func(name string, data []byte) error {
			if name == headPath {
				headWrites++
				if mode == "evidence-intent-head" || headWrites == 2 {
					waitForKill() // The record is already renamed and directory-synced.
					return errors.New("child continued past the crash point")
				}
			}
			return replace(name, data)
		}
		if mode == "evidence-intent-head" {
			s.store.sqlite.clock = testClockFunc(func() (clock.Observation, error) {
				t.Error("clock sampled before the intent head was durable")
				return f.Observe()
			})
		}
		_, _ = s.Redeem(id, id.Member, id.Resource)
	case "evidence-confirmed-fault", "evidence-fault-write", "evidence-before-fault-write", "evidence-settled-crash":
		serviceRedeem(t, s, id)
		if mode == "evidence-settled-crash" {
			waitForKill()
			return
		}
		if mode != "evidence-confirmed-fault" {
			s.evidence.replaceFile = func(name string, data []byte) error {
				if name == s.evidence.base+".evidence" {
					var record evidenceRecord
					if err := json.Unmarshal(data, &record); err != nil {
						t.Fatal(err)
					}
					if record.State == evidenceFaulted {
						if mode == "evidence-before-fault-write" {
							waitForKill()
						}
						return errors.New("injected independent fault write failure")
					}
				}
				return replace(name, data)
			}
		}
		serviceCommitHook(t, s, func() int { return 1 })
		f.advance(time.Minute, time.Minute+3*time.Second)
		if status, err := s.Status(id, id.Member, id.Resource); status != (Status{}) || !errors.Is(err, ErrStorage) {
			t.Fatalf("status with failed SQLite persistence = %+v, %v", status, err)
		}
		assertSafety(t, s, safetyRunning)
		assertClockSQLCount(t, s.store, "SELECT count(*) FROM clock_events WHERE kind = 'fault'", 0)
		waitForKill()
	default:
		t.Fatalf("unknown evidence subprocess mode %q", mode)
	}
}
