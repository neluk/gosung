package lifecycle_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"gosung/internal/lifecycle"
	"gosung/internal/policy"
)

const (
	member   = "member-a"
	resource = "resource-a"
)

// New York is on UTC-05:00 on the test date.
func local(hour, minute int) time.Time {
	return time.Date(2024, time.February, 15, hour+5, minute, 0, 0, time.UTC)
}

func newStore(t *testing.T) *lifecycle.Store {
	t.Helper()
	p, err := policy.ParseYAML([]byte("timezone: America/New_York\nreward_minutes: 30\ndaily_cutoff: '19:00'\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := lifecycle.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func issue(t *testing.T, s *lifecycle.Store, at time.Time) lifecycle.GrantID {
	t.Helper()
	id, err := s.IssueEligible(member, resource, at)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func redeem(t *testing.T, s *lifecycle.Store, id lifecycle.GrantID, at time.Time) lifecycle.Status {
	t.Helper()
	status, err := s.Redeem(id, member, resource, at)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func statusAt(t *testing.T, s *lifecycle.Store, id lifecycle.GrantID, at time.Time) lifecycle.Status {
	t.Helper()
	status, err := s.Status(id, member, resource, at)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func checkStatus(t *testing.T, got lifecycle.Status, grant lifecycle.GrantState, session lifecycle.SessionState, redeemedAt, deadline time.Time, remaining time.Duration) {
	t.Helper()
	if got.Grant != grant || got.Session != session || !got.RedeemedAt.Equal(redeemedAt) || !got.Deadline.Equal(deadline) || got.Remaining != remaining {
		t.Fatalf("status = %+v, want grant %s, session %s, redeemed at %v, deadline %v, remaining %v", got, grant, session, redeemedAt, deadline, remaining)
	}
}

func TestIssuanceAndExplicitRedemption(t *testing.T) {
	s := newStore(t)
	issuedAt, redeemedAt := local(8, 0), local(12, 0)
	want := lifecycle.GrantID{Member: member, Resource: resource, Day: policy.Date{Year: 2024, Month: time.February, Day: 15}}
	if s.Admit(want, member, resource, issuedAt) {
		t.Fatal("admitted without a grant")
	}
	if _, err := s.Status(want, member, resource, issuedAt); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("unknown status error = %v", err)
	}
	id := issue(t, s, issuedAt)
	if id != want || issue(t, s, issuedAt.Add(time.Hour)) != id {
		t.Fatalf("grant identity = %+v, want %+v on both requests", id, want)
	}
	checkStatus(t, statusAt(t, s, id, issuedAt), lifecycle.GrantIssued, lifecycle.SessionNone, time.Time{}, time.Time{}, 0)
	checkStatus(t, statusAt(t, s, id, redeemedAt), lifecycle.GrantIssued, lifecycle.SessionNone, time.Time{}, time.Time{}, 0)
	if s.Admit(id, member, resource, redeemedAt) {
		t.Fatal("admitted with an unredeemed grant")
	}
	if _, err := s.Terminate(id, member, resource, redeemedAt); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("termination without a session error = %v", err)
	}
	start := redeem(t, s, id, redeemedAt)
	checkStatus(t, start, lifecycle.GrantRedeemed, lifecycle.SessionActive, redeemedAt, local(12, 30), 30*time.Minute)
	if !s.Admit(id, member, resource, redeemedAt) || s.Admit(id, member, resource, redeemedAt.Add(-time.Nanosecond)) {
		t.Fatal("admission must begin at redemption")
	}
	if issue(t, s, redeemedAt) != id {
		t.Fatal("duplicate issuance replaced a redeemed grant")
	}
	retryAt := redeemedAt.Add(7 * time.Minute)
	checkStatus(t, redeem(t, s, id, retryAt.In(time.FixedZone("UTC+09", 9*60*60))), lifecycle.GrantRedeemed, lifecycle.SessionActive, redeemedAt, start.Deadline, 23*time.Minute)
}

func TestMemberUniquenessUsesPolicyDateAcrossResources(t *testing.T) {
	s := newStore(t)
	at := local(14, 0)
	id := issue(t, s, at)
	// This timestamp falls on the next UTC day and the same New York day.
	late := local(21, 0)
	if duplicate := issue(t, s, late); duplicate != id {
		t.Fatalf("duplicate = %+v, want %+v", duplicate, id)
	}
	if _, err := s.IssueEligible(member, "resource-b", late); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("conflicting resource issuance error = %v", err)
	}
	other, err := s.IssueEligible("member-b", "resource-b", at)
	if err != nil || other == id || other.Day != id.Day {
		t.Fatalf("independent member grant = %+v, %v", other, err)
	}
	if _, err := s.Redeem(other, other.Member, other.Resource, at); err != nil {
		t.Fatalf("redeeming independent member's grant: %v", err)
	}
	if s.Admit(id, member, resource, at) || !s.Admit(other, other.Member, other.Resource, at) {
		t.Fatal("redemption did not stay scoped to the independent member")
	}
	checkStatus(t, redeem(t, s, id, at), lifecycle.GrantRedeemed, lifecycle.SessionActive, at, local(14, 30), 30*time.Minute)
}

func TestCutoff(t *testing.T) {
	cutoff := local(19, 0)
	for _, tt := range []struct {
		name      string
		at        time.Time
		remaining time.Duration
	}{
		{"before cutoff", cutoff.Add(-15 * time.Minute), 15 * time.Minute},
		{"last nanosecond", cutoff.Add(-time.Nanosecond), time.Nanosecond},
		{"at cutoff", cutoff, 0},
		{"after cutoff", cutoff.Add(time.Nanosecond), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newStore(t)
			id := issue(t, s, local(18, 0))
			status, err := s.Redeem(id, member, resource, tt.at)
			if tt.remaining == 0 {
				if !errors.Is(err, policy.ErrCutoffReached) || status != (lifecycle.Status{}) || s.Admit(id, member, resource, tt.at) {
					t.Fatalf("cutoff redemption = %+v, %v", status, err)
				}
				checkStatus(t, statusAt(t, s, id, tt.at), lifecycle.GrantIssued, lifecycle.SessionNone, time.Time{}, time.Time{}, 0)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkStatus(t, status, lifecycle.GrantRedeemed, lifecycle.SessionActive, tt.at, cutoff, tt.remaining)
			if !s.Admit(id, member, resource, tt.at) || s.Admit(id, member, resource, cutoff) {
				t.Fatal("admission must end at cutoff")
			}
		})
	}
}

func TestSessionExpiryAndReconnect(t *testing.T) {
	s := newStore(t)
	at, deadline := local(13, 0), local(13, 30)
	id := issue(t, s, at)
	redeem(t, s, id, at)
	if !s.Admit(id, member, resource, at) {
		t.Fatal("initial admission denied")
	}
	// No lifecycle call is needed while disconnected. Reconnect uses Admit.
	reconnect := at.Add(22 * time.Minute)
	if !s.Admit(id, member, resource, reconnect) {
		t.Fatal("reconnect denied during active session")
	}
	checkStatus(t, statusAt(t, s, id, reconnect), lifecycle.GrantRedeemed, lifecycle.SessionActive, at, deadline, 8*time.Minute)
	last := deadline.Add(-time.Nanosecond)
	if !s.Admit(id, member, resource, last) {
		t.Fatal("admission denied immediately before expiry")
	}
	checkStatus(t, statusAt(t, s, id, last), lifecycle.GrantRedeemed, lifecycle.SessionActive, at, deadline, time.Nanosecond)
	for _, when := range []time.Time{deadline, deadline.Add(time.Nanosecond), last} {
		if s.Admit(id, member, resource, when) {
			t.Fatalf("expired session admitted at %v", when)
		}
		checkStatus(t, statusAt(t, s, id, when), lifecycle.GrantRedeemed, lifecycle.SessionExpired, at, deadline, 0)
	}
	if issue(t, s, deadline) != id {
		t.Fatal("expiry allowed a fresh reward on the same day")
	}
	if _, err := s.Redeem(id, member, resource, deadline); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("expired session redemption error = %v", err)
	}
	status, err := s.Terminate(id, member, resource, deadline)
	if err != nil {
		t.Fatal(err)
	}
	checkStatus(t, status, lifecycle.GrantRedeemed, lifecycle.SessionExpired, at, deadline, 0)
}

func TestVoluntaryTermination(t *testing.T) {
	s := newStore(t)
	at, ended, deadline := local(10, 0), local(10, 6), local(10, 30)
	id := issue(t, s, at)
	redeem(t, s, id, at)
	checkStatus(t, statusAt(t, s, id, ended), lifecycle.GrantRedeemed, lifecycle.SessionActive, at, deadline, 24*time.Minute)
	for _, when := range []time.Time{ended, ended.Add(time.Minute), deadline} {
		status, err := s.Terminate(id, member, resource, when)
		if err != nil {
			t.Fatal(err)
		}
		checkStatus(t, status, lifecycle.GrantRedeemed, lifecycle.SessionForfeited, at, deadline, 0)
		if s.Admit(id, member, resource, when) {
			t.Fatalf("admitted after forfeiture at %v", when)
		}
	}
	if issue(t, s, ended) != id {
		t.Fatal("forfeiture allowed a fresh reward on the same day")
	}
	if _, err := s.Redeem(id, member, resource, ended); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("forfeited grant redemption error = %v", err)
	}
	checkStatus(t, statusAt(t, s, id, ended), lifecycle.GrantRedeemed, lifecycle.SessionForfeited, at, deadline, 0)
}

func TestUnredeemedGrantExpiresAtLocalMidnight(t *testing.T) {
	s := newStore(t)
	at, midnight := local(18, 0), local(24, 0)
	id := issue(t, s, at)
	checkStatus(t, statusAt(t, s, id, midnight.Add(-time.Nanosecond)), lifecycle.GrantIssued, lifecycle.SessionNone, time.Time{}, time.Time{}, 0)
	if _, err := s.Redeem(id, member, resource, midnight); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("previous-day redemption error = %v", err)
	}
	checkStatus(t, statusAt(t, s, id, midnight), lifecycle.GrantExpired, lifecycle.SessionNone, time.Time{}, time.Time{}, 0)
	if issue(t, s, at) != id {
		t.Fatal("retry replaced an expired unredeemed grant")
	}
	if _, err := s.Redeem(id, member, resource, at); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("retry reactivated expired grant: %v", err)
	}
	next, err := s.IssueEligible(member, "resource-b", midnight)
	if err != nil || next.Day != (policy.Date{Year: 2024, Month: time.February, Day: 16}) {
		t.Fatalf("next-day grant = %+v, %v", next, err)
	}
	if s.Admit(id, member, resource, midnight) || s.Admit(next, member, next.Resource, midnight) {
		t.Fatal("midnight conferred access without fresh redemption")
	}
	status, err := s.Redeem(next, member, next.Resource, midnight)
	if err != nil {
		t.Fatal(err)
	}
	checkStatus(t, status, lifecycle.GrantRedeemed, lifecycle.SessionActive, midnight, midnight.Add(30*time.Minute), 30*time.Minute)
}

func TestScopeDenialsDoNotChangeReward(t *testing.T) {
	s := newStore(t)
	at := local(11, 0)
	id := issue(t, s, at)
	redeem(t, s, id, at)
	wrongMember, wrongResource, wrongDay := id, id, id
	wrongMember.Member = "member-b"
	wrongResource.Resource = "resource-b"
	wrongDay.Day.Day--
	for _, tt := range []struct {
		name     string
		id       lifecycle.GrantID
		member   string
		resource string
	}{
		{"member mismatch", id, wrongMember.Member, resource},
		{"resource mismatch", id, member, wrongResource.Resource},
		{"unknown member", wrongMember, wrongMember.Member, resource},
		{"unknown resource", wrongResource, member, wrongResource.Resource},
		{"unknown day", wrongDay, member, resource},
		{"unknown grant", lifecycle.GrantID{}, member, resource},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkDenied(t, s, tt.id, tt.member, tt.resource, at, lifecycle.ErrDenied)
			checkDenied(t, s, tt.id, tt.member, tt.resource, local(12, 0), lifecycle.ErrDenied)
		})
	}
	if _, err := s.IssueEligible(member, wrongResource.Resource, local(12, 0)); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("conflicting issuance error = %v", err)
	}
	checkStatus(t, statusAt(t, s, id, at), lifecycle.GrantRedeemed, lifecycle.SessionActive, at, local(11, 30), 30*time.Minute)
}

func TestInvalidRequestsFailClosed(t *testing.T) {
	if s, err := lifecycle.New(policy.Policy{}); s != nil || !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("invalid policy store = %v, %v", s, err)
	}
	at := local(9, 0)
	s := newStore(t)
	id := issue(t, s, at)
	for _, tt := range []struct {
		name     string
		member   string
		resource string
		at       time.Time
	}{
		{"missing time", member, resource, time.Time{}},
		{"missing member", "", resource, at},
		{"blank resource", member, " \t", at},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := s.IssueEligible(tt.member, tt.resource, tt.at); !errors.Is(err, lifecycle.ErrInvalidInput) {
				t.Fatalf("invalid issuance error = %v", err)
			}
			checkDenied(t, s, id, tt.member, tt.resource, tt.at, lifecycle.ErrInvalidInput)
		})
	}
	checkDenied(t, s, id, member, resource, at.Add(-time.Nanosecond), lifecycle.ErrDenied)
	if _, err := s.IssueEligible(member, resource, at.Add(-time.Nanosecond)); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("duplicate before issuance error = %v", err)
	}
	checkStatus(t, statusAt(t, s, id, at), lifecycle.GrantIssued, lifecycle.SessionNone, time.Time{}, time.Time{}, 0)
	redeem(t, s, id, at)
	checkDenied(t, s, id, member, resource, at.AddDate(0, 0, -1), lifecycle.ErrDenied)
	checkStatus(t, statusAt(t, s, id, at), lifecycle.GrantRedeemed, lifecycle.SessionActive, at, at.Add(30*time.Minute), 30*time.Minute)
	for _, uninitialized := range []*lifecycle.Store{{}, nil} {
		if _, err := uninitialized.IssueEligible(member, resource, at); err == nil {
			t.Fatal("uninitialized store issued a grant")
		}
		if uninitialized.Admit(id, member, resource, at) {
			t.Fatal("uninitialized store admitted access")
		}
	}
}

func checkDenied(t *testing.T, s *lifecycle.Store, id lifecycle.GrantID, member, resource string, at time.Time, wantErr error) {
	t.Helper()
	if s.Admit(id, member, resource, at) {
		t.Error("admission was granted")
	}
	for name, operation := range map[string]func(lifecycle.GrantID, string, string, time.Time) (lifecycle.Status, error){
		"redeem": s.Redeem, "status": s.Status, "terminate": s.Terminate,
	} {
		if status, err := operation(id, member, resource, at); !errors.Is(err, wantErr) || status != (lifecycle.Status{}) {
			t.Errorf("%s = %+v, %v, want empty status and %v", name, status, err, wantErr)
		}
	}
}

func TestConcurrentIssuance(t *testing.T) {
	s := newStore(t)
	at := local(8, 0)
	resources := []string{resource, "resource-b"}
	type result struct {
		id  lifecycle.GrantID
		err error
	}
	results := make([]result, 64)
	runConcurrently(len(results), func(i int) {
		results[i].id, results[i].err = s.IssueEligible(member, resources[i%len(resources)], at)
	})
	var winner lifecycle.GrantID
	for _, result := range results {
		if result.err == nil {
			winner = result.id
			break
		}
	}
	if winner == (lifecycle.GrantID{}) {
		t.Fatal("no grant was issued")
	}
	for i, result := range results {
		if resources[i%len(resources)] == winner.Resource {
			if result.err != nil || result.id != winner {
				t.Fatalf("matching retry %d = %+v, %v, want %+v", i, result.id, result.err, winner)
			}
		} else if !errors.Is(result.err, lifecycle.ErrDenied) || result.id != (lifecycle.GrantID{}) {
			t.Fatalf("conflicting request %d = %+v, %v", i, result.id, result.err)
		}
	}
}

func TestConcurrentRedemption(t *testing.T) {
	s := newStore(t)
	at := local(12, 0)
	id := issue(t, s, at)
	type result struct {
		status lifecycle.Status
		err    error
	}
	results := make([]result, 64)
	runConcurrently(len(results), func(i int) {
		results[i].status, results[i].err = s.Redeem(id, member, resource, at.Add(time.Duration(i)*time.Second))
	})
	after := at.Add(time.Duration(len(results)) * time.Second)
	final := statusAt(t, s, id, after)
	if final.RedeemedAt.Before(at) || !final.RedeemedAt.Before(after) {
		t.Fatalf("redemption did not use a request time: %+v", final)
	}
	deadline := final.RedeemedAt.Add(30 * time.Minute)
	checkStatus(t, final, lifecycle.GrantRedeemed, lifecycle.SessionActive, final.RedeemedAt, deadline, deadline.Sub(after))
	for i, result := range results {
		when := at.Add(time.Duration(i) * time.Second)
		if when.Before(final.RedeemedAt) {
			if !errors.Is(result.err, lifecycle.ErrDenied) {
				t.Fatalf("retry %d predates redemption and returned %v", i, result.err)
			}
			continue
		}
		if result.err != nil {
			t.Fatalf("retry %d: %v", i, result.err)
		}
		checkStatus(t, result.status, lifecycle.GrantRedeemed, lifecycle.SessionActive, final.RedeemedAt, deadline, deadline.Sub(when))
	}
}

func TestConcurrentAdmissionTerminationAndRedemption(t *testing.T) {
	s := newStore(t)
	at, ended, deadline := local(9, 0), local(9, 5), local(9, 30)
	id := issue(t, s, at)
	redeem(t, s, id, at)
	runConcurrently(96, func(i int) {
		switch i % 3 {
		case 0:
			s.Admit(id, member, resource, ended)
		case 1:
			status, err := s.Terminate(id, member, resource, ended)
			if err != nil || status.Session != lifecycle.SessionForfeited || status.Remaining != 0 {
				t.Errorf("termination = %+v, %v", status, err)
			}
			if s.Admit(id, member, resource, ended) {
				t.Error("admission succeeded after termination returned")
			}
		case 2:
			status, err := s.Redeem(id, member, resource, ended)
			if err == nil {
				if status.Session != lifecycle.SessionActive || !status.RedeemedAt.Equal(at) || !status.Deadline.Equal(deadline) || status.Remaining != 25*time.Minute {
					t.Errorf("active retry changed session: %+v", status)
				}
			} else if !errors.Is(err, lifecycle.ErrDenied) {
				t.Errorf("redemption retry error = %v", err)
			}
		}
	})
	if s.Admit(id, member, resource, ended) {
		t.Fatal("concurrent retries reactivated a forfeited session")
	}
	checkStatus(t, statusAt(t, s, id, ended), lifecycle.GrantRedeemed, lifecycle.SessionForfeited, at, deadline, 0)
}

func runConcurrently(count int, run func(int)) {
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
