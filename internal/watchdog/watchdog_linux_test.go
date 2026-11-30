//go:build linux && cgo

package watchdog

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

func syntheticConfig() Config {
	return Config{
		Scope:       lease.Scope{Member: "member", Resource: "desk", Day: "2025-04-03"},
		WatchdogUID: 1001,
	}
}

type requestFunc func(context.Context, lease.Request) (lease.Grant, error)

func (f requestFunc) RequestLease(ctx context.Context, r lease.Request) (lease.Grant, error) {
	return f(ctx, r)
}

type manualTimer struct{ done chan struct{} }

func (m manualTimer) Done() <-chan struct{} { return m.done }
func (m manualTimer) Stop()                 {}

type testClock struct {
	sample clock.Observation
	err    error
}

func (c *testClock) Observe() (clock.Observation, error) { return c.sample, c.err }

func TestGateRejectsReplaySuspendAndClockFault(t *testing.T) {
	config := syntheticConfig()
	for _, problem := range []string{"replay", "suspend", "boot change", "clock source", "elapsed rollback", "wall discontinuity"} {
		t.Run(problem, func(t *testing.T) {
			c := &testClock{sample: clock.Observation{
				Wall: time.Date(2025, 4, 3, 11, 0, 0, 0, time.UTC), BootID: "11111111-1111-4111-8111-111111111111",
				BootBefore: 10 * time.Second, BootAfter: 10 * time.Second,
			}}
			g, err := newGate(config, c, func(time.Duration, time.Time) (alarm, error) {
				return manualTimer{make(chan struct{})}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			p := lease.Permit{Requested: 10 * time.Second, Grant: lease.Grant{
				Scope: config.Scope, Generation: lease.NewToken(), Session: lease.NewToken(), Nonce: lease.NewToken(),
				WatchdogUID: config.WatchdogUID, BootID: c.sample.BootID, Issued: 10 * time.Second,
				Expires: 15 * time.Second, SessionEnd: time.Minute, WallEnd: c.sample.Wall.Add(time.Minute),
				Renewal: lease.MaxRenewal,
			}}
			if _, err := g.accept(p); err != nil || !g.Allowed() {
				t.Fatalf("initial gate validation: %v", err)
			}
			switch problem {
			case "replay":
				if _, err := g.accept(p); !errors.Is(err, lease.ErrInvalid) {
					t.Fatalf("accepted duplicate private permit: %v", err)
				}
				return
			case "suspend":
				c.sample.BootBefore += 10 * time.Second
				c.sample.BootAfter += 10 * time.Second
				c.sample.Wall = c.sample.Wall.Add(10 * time.Second)
			case "boot change":
				c.sample.BootID = "22222222-2222-4222-8222-222222222222"
			case "clock source":
				c.err = errors.New("synthetic clock unavailable")
			case "elapsed rollback":
				c.sample.BootBefore--
			case "wall discontinuity":
				c.sample.Wall = c.sample.Wall.Add(3 * time.Second)
			}
			if g.Allowed() {
				t.Fatal("gate authorized after invalid time")
			}
			select {
			case <-g.Done():
			default:
				t.Fatal("gate did not request workload revocation")
			}
			if _, err := g.accept(p); !errors.Is(err, lease.ErrExpired) {
				t.Fatalf("stopped gate was revived: %v", err)
			}
		})
	}
}

func TestWatchdogBlockedIPCCannotDelayExpiry(t *testing.T) {
	testWatchdogFailure(t, "block", lease.ErrExpired)
}

func TestWatchdogRevokesOnDenialOrInvalidResponse(t *testing.T) {
	t.Run("explicit denial", func(t *testing.T) { testWatchdogFailure(t, "deny", lease.ErrDenied) })
	t.Run("mismatched reply", func(t *testing.T) { testWatchdogFailure(t, "wrong nonce", lease.ErrInvalid) })
}

func testWatchdogFailure(t *testing.T, mode string, want error) {
	t.Helper()
	config := syntheticConfig()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	sink, err := NewPipe(writer)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	gateResult := make(chan error, 1)
	go func() { gateResult <- gate.Run(ctx, reader) }()

	source := clock.Native{}
	generation, session := lease.NewToken(), lease.NewToken()
	created, err := source.Observe()
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	renewalAttempt := make(chan struct{})
	refreshed := make(chan string, 1)
	var renewals int
	requester := requestFunc(func(_ context.Context, r lease.Request) (lease.Grant, error) {
		if r.Generation != "" {
			renewals++
			if r.Generation != generation || r.Session != session {
				return lease.Grant{}, lease.ErrInvalid
			}
			if renewals == 1 {
				close(renewalAttempt)
			}
			switch mode {
			case "block":
				<-release // Deliberately does not honor cancellation.
				return lease.Grant{}, errors.New("late transport failure")
			case "deny":
				return lease.Grant{}, lease.ErrDenied
			case "renew":
				if renewals == 2 {
					return lease.Grant{}, lease.ErrDenied
				}
				refreshed <- r.Nonce
			case "wrong nonce":
				r.Nonce = lease.NewToken()
			}
		}
		sample, err := source.Observe()
		if err != nil {
			return lease.Grant{}, err
		}
		return lease.Grant{
			Scope: r.Scope, Nonce: r.Nonce, Generation: generation, Session: session, WatchdogUID: config.WatchdogUID,
			BootID: sample.BootID, Issued: sample.BootBefore, Expires: sample.BootBefore + 300*time.Millisecond,
			SessionEnd: created.BootBefore + time.Minute, WallEnd: created.Wall.Add(time.Minute), Renewal: 65 * time.Millisecond,
		}, nil
	})
	ended := make(chan error, 1)
	go func() { ended <- Run(ctx, config, requester, sink) }()
	select {
	case <-renewalAttempt:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	gate.mu.Lock()
	deadline := gate.permit.Deadline()
	gate.mu.Unlock()
	if deadline == 0 {
		t.Fatal("gate never accepted the first lease")
	}
	select {
	case err := <-ended:
		if !errors.Is(err, want) {
			t.Fatalf("watchdog result = %v; want %v", err, want)
		}
	case <-ctx.Done():
		t.Fatal("blocked renewal delayed local expiry")
	}
	select {
	case <-gate.Done():
	case <-ctx.Done():
		t.Fatal("resource gate did not revoke")
	}
	now, err := source.Observe()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("resource denial observed %s relative to absolute permit deadline", now.BootAfter-deadline)
	if gate.Allowed() {
		t.Fatal("resource remained authorized after denial")
	}
	<-gateResult
	if mode == "renew" {
		gate.mu.Lock()
		acceptedNonce := gate.permit.Nonce
		gate.mu.Unlock()
		if expected := <-refreshed; acceptedNonce != expected {
			t.Fatal("verified renewal did not refresh the gate")
		}
	}
}

func TestWatchdogRenewsWithPinnedSession(t *testing.T) {
	testWatchdogFailure(t, "renew", lease.ErrDenied)
}
