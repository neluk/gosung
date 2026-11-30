package lease

import (
	"errors"
	"testing"
	"time"

	"gosung/internal/clock"
)

func example() (Request, Grant, clock.Observation, clock.Observation) {
	scope := Scope{Member: "member", Resource: "desk-1", Day: "2025-04-03"}
	req := Request{Scope: scope, Nonce: NewToken(), Session: NewToken(), Generation: NewToken()}
	boot := "11111111-1111-4111-8111-111111111111"
	wall := time.Date(2025, 4, 3, 11, 0, 0, 0, time.UTC)
	grant := Grant{
		Scope: scope, Nonce: req.Nonce, Generation: req.Generation, Session: req.Session,
		WatchdogUID: 123, BootID: boot, Issued: 11 * time.Second, Expires: 16 * time.Second,
		SessionEnd: time.Minute, WallEnd: wall.Add(time.Minute), Renewal: MaxRenewal,
	}
	before := clock.Observation{Wall: wall, BootID: boot, BootBefore: 10 * time.Second, BootAfter: 10 * time.Second}
	after := clock.Observation{Wall: wall.Add(2 * time.Second), BootID: boot, BootBefore: 12 * time.Second, BootAfter: 12 * time.Second}
	return req, grant, before, after
}

func TestLeaseCorrelatesAndChargesDelay(t *testing.T) {
	r, g, before, after := example()
	p, err := Accept(r, g, 123, before, after)
	if err != nil || p.Deadline() != 15*time.Second {
		t.Fatalf("local deadline = %s, %v", p.Deadline(), err)
	}
	after.BootBefore, after.BootAfter = p.Deadline(), p.Deadline()
	if _, err := Accept(r, g, 123, before, after); !errors.Is(err, ErrExpired) {
		t.Fatalf("response at local boundary = %v", err)
	}
	if p.Follows(p) {
		t.Fatal("duplicate permit rearmed its lifetime")
	}
	next := p
	next.Nonce, next.Requested = NewToken(), 11*time.Second
	next.Issued, next.Expires = 12*time.Second, 17*time.Second
	if !next.Follows(p) || p.Follows(next) {
		t.Fatal("permit-order checks did not reject an older reply")
	}
}

func TestLeaseRejectsMismatchedOrStaleResponses(t *testing.T) {
	for _, test := range []struct {
		name  string
		fault func(*Grant, *clock.Observation)
	}{
		{"nonce", func(g *Grant, _ *clock.Observation) { g.Nonce = NewToken() }},
		{"resource", func(g *Grant, _ *clock.Observation) { g.Scope.Resource = "other" }},
		{"member", func(g *Grant, _ *clock.Observation) { g.Scope.Member = "other" }},
		{"day", func(g *Grant, _ *clock.Observation) { g.Scope.Day = "2025-04-04" }},
		{"session", func(g *Grant, _ *clock.Observation) { g.Session = NewToken() }},
		{"generation", func(g *Grant, _ *clock.Observation) { g.Generation = NewToken() }},
		{"watchdog", func(g *Grant, _ *clock.Observation) { g.WatchdogUID++ }},
		{"controller boot", func(g *Grant, _ *clock.Observation) { g.BootID = "22222222-2222-4222-8222-222222222222" }},
		{"local boot", func(_ *Grant, after *clock.Observation) { after.BootID = "22222222-2222-4222-8222-222222222222" }},
		{"bad sample", func(_ *Grant, after *clock.Observation) { after.BootBefore = after.BootAfter + 1 }},
		{"too long", func(g *Grant, _ *clock.Observation) { g.Expires++ }},
		{"past session elapsed end", func(g *Grant, _ *clock.Observation) { g.SessionEnd = g.Expires - 1 }},
		{"future issue", func(g *Grant, _ *clock.Observation) { g.Issued += 2 * time.Second }},
		{"old issue", func(g *Grant, _ *clock.Observation) { g.Issued, g.Expires = 9*time.Second, 14*time.Second }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, g, before, after := example()
			test.fault(&g, &after)
			if _, err := Accept(r, g, 123, before, after); !errors.Is(err, ErrInvalid) {
				t.Fatalf("mismatched permit = %v", err)
			}
		})
	}
	r, g, before, after := example()
	after.Wall = g.WallEnd
	if _, err := Accept(r, g, 123, before, after); !errors.Is(err, ErrExpired) {
		t.Fatalf("wall deadline = %v", err)
	}
}

func TestLeaseTimingAndDeadlineBounds(t *testing.T) {
	if !DefaultTiming().Valid() {
		t.Fatal("default timing invalid")
	}
	for _, timing := range []Timing{
		{MaxDuration + 1, MaxRenewal}, {MaxDuration, MaxRenewal + 1},
		{MinDuration - 1, MinRenewal}, {MaxDuration, MinRenewal - 1}, {MinDuration, MinDuration},
	} {
		if timing.Valid() {
			t.Errorf("accepted unsafe timing %+v", timing)
		}
	}
	const start = 10 * time.Second
	for _, test := range []struct {
		name                string
		elapsed, wall, want time.Duration
	}{
		{"max", time.Minute, time.Minute, start + MaxDuration},
		{"wall", time.Minute, time.Second, start + time.Second},
		{"elapsed", start + time.Second, time.Minute, start + time.Second - time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := Bound(start, start+time.Millisecond, test.elapsed, test.wall, MaxDuration)
			if err != nil || got != test.want {
				t.Fatalf("expiry = %s, %v; want %s", got, err, test.want)
			}
		})
	}
	if _, err := Bound(start, start, start, time.Second, MaxDuration); !errors.Is(err, ErrExpired) {
		t.Fatalf("elapsed deadline must deny: %v", err)
	}
}
