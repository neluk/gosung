package lifecycle

import (
	"errors"
	"testing"
	"time"

	"gosung/internal/policy"
)

func TestInconsistentRecordFailsClosed(t *testing.T) {
	p, err := policy.ParseYAML([]byte("timezone: UTC\nreward_minutes: 30\ndaily_cutoff: '19:00'\n"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2024, time.February, 15, 10, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name    string
		corrupt func(*grant)
	}{
		{"unknown grant state", func(g *grant) { g.state = "" }},
		{"active session on unredeemed grant", func(g *grant) { g.state = GrantIssued }},
		{"missing deadline", func(g *grant) { g.deadline = time.Time{} }},
		{"deadline conflicts with policy", func(g *grant) { g.deadline = g.deadline.Add(time.Minute) }},
		{"deadline beyond the grant day", func(g *grant) { g.deadline = g.midnight.Add(time.Minute) }},
		{"invalid day boundary", func(g *grant) { g.midnight = g.issuedAt }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(p)
			if err != nil {
				t.Fatal(err)
			}
			id, err := s.IssueEligible("member-a", "resource-a", at)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Redeem(id, id.Member, id.Resource, at); err != nil {
				t.Fatal(err)
			}
			tt.corrupt(s.grants[memberDay{member: id.Member, day: id.Day}])
			if s.Admit(id, id.Member, id.Resource, at) {
				t.Fatal("inconsistent record conferred access")
			}
			if _, err := s.Redeem(id, id.Member, id.Resource, at); !errors.Is(err, ErrDenied) {
				t.Fatalf("redemption of inconsistent record: %v", err)
			}
			if _, err := s.IssueEligible(id.Member, id.Resource, at); !errors.Is(err, ErrDenied) {
				t.Fatalf("issuance over inconsistent record: %v", err)
			}
		})
	}
}
