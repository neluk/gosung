// Package lifecycle tracks Gosung grants and sessions.
package lifecycle

import (
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

var (
	// ErrInvalidInput indicates a missing timestamp or identity.
	ErrInvalidInput = errors.New("invalid lifecycle input")
	// ErrDenied indicates an unknown, mismatched, or unavailable reward.
	ErrDenied = errors.New("reward access denied")
)

// GrantID identifies a reward's member, resource, and policy-local date.
// Callers supply the authenticated member and requested resource separately.
type GrantID struct {
	Member   string
	Resource string
	Day      policy.Date
}

// GrantState describes the use of a day's eligibility.
type GrantState string

const (
	GrantIssued   GrantState = "issued"
	GrantRedeemed GrantState = "redeemed"
	GrantExpired  GrantState = "expired"
)

// SessionState describes access through a grant's sole session.
type SessionState string

const (
	SessionNone      SessionState = "none"
	SessionActive    SessionState = "active"
	SessionExpired   SessionState = "expired"
	SessionForfeited SessionState = "forfeited"
)

// Status is a snapshot of a grant and its sole session. RedeemedAt and Deadline
// are zero until redemption. Remaining is positive only while active.
type Status struct {
	Grant      GrantState
	Session    SessionState
	RedeemedAt time.Time
	Deadline   time.Time
	Remaining  time.Duration
}

// Store is the deterministic in-memory lifecycle. Construct it with New and
// use it by pointer. All time inputs must come from a trusted caller.
type Store struct {
	mu     sync.Mutex
	policy policy.Policy
	grants map[memberDay]*grant
}

type memberDay struct {
	member string
	day    policy.Date
}

type grant struct {
	id            GrantID
	issuedAt      time.Time
	midnight      time.Time
	state         GrantState
	session       SessionState
	redeemedAt    time.Time
	deadline      time.Time
	terminalAt    time.Time
	clockTerminal string
	bootID        string
	bootStarted   time.Duration
	bootDeadline  time.Duration
}

// A grant edit receives the current record and returns its replacement, if any.
// A denial can also return an expiry to persist before reporting the denial.
type grantEdit func(current *grant) (next *grant, decision error)

type clockView struct {
	clock.Observation
	baseline clock.Observation
	wallHigh time.Time
}

type grantUpdate func(memberDay, grantEdit) error

const (
	terminalElapsed   = "elapsed"
	terminalFault     = "clock_fault"
	terminalMigration = "migration"
	terminalService   = "service_safety"
)

var errInvalidTiming = errors.New("invalid session clock timing")

func (s *Store) ready() bool {
	return s != nil && s.grants != nil
}

func (s *Store) update(key memberDay, edit grantEdit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, decision := edit(s.grants[key])
	if next != nil {
		s.grants[key] = next
	}
	return decision
}

// New constructs an empty store using a validated policy.
func New(p policy.Policy) (*Store, error) {
	if _, err := p.CalendarDay(time.Time{}); err != nil {
		return nil, err
	}
	return &Store{policy: p, grants: make(map[memberDay]*grant)}, nil
}

// IssueEligible records eligibility supplied by trusted internal code. The
// caller determines eligibility and validates the member and resource. A retry
// for the same member, resource, and day returns the existing grant ID when
// its timestamp is consistent with the record.
func (s *Store) IssueEligible(member, resource string, at time.Time) (GrantID, error) {
	if !validRequest(member, resource, at) {
		return GrantID{}, ErrInvalidInput
	}
	if !s.ready() {
		return GrantID{}, ErrDenied
	}
	return issue(s.policy, s.update, member, resource, at.UTC(), nil)
}

func issue(p policy.Policy, update grantUpdate, member, resource string, at time.Time, sample *clockView) (GrantID, error) {
	day, err := p.CalendarDay(at)
	if err != nil {
		return GrantID{}, err
	}
	if sample != nil && sample.wallHigh.After(at) {
		wallDay, err := p.CalendarDay(sample.wallHigh)
		if err != nil {
			return GrantID{}, err
		}
		if wallDay != day {
			return GrantID{}, ErrDenied
		}
	}
	id := GrantID{Member: member, Resource: resource, Day: day}
	key := memberDay{member: member, day: day}

	err = update(key, func(current *grant) (*grant, error) {
		if current != nil {
			next := *current
			if err := next.evaluate(p, id, day, at, sample); err != nil {
				return nil, err
			}
			return &next, nil
		}
		midnight, err := p.NextLocalMidnight(at)
		if err != nil {
			return nil, err
		}
		if !midnight.After(at) {
			return nil, ErrDenied
		}
		return &grant{id: id, issuedAt: at, midnight: midnight, state: GrantIssued, session: SessionNone}, nil
	})
	if err != nil {
		return GrantID{}, err
	}
	return id, nil
}

// Redeem starts the sole session for a grant. An active retry returns the
// original redemption time and deadline with updated remaining time.
func (s *Store) Redeem(id GrantID, member, resource string, at time.Time) (Status, error) {
	if !s.ready() {
		return Status{}, ErrDenied
	}
	return s.access(id, member, resource, at, redeem(s.policy, nil))
}

type grantAction func(*grant, time.Time) error

func redeem(p policy.Policy, sample *clockView) grantAction {
	return func(g *grant, at time.Time) error {
		if g.session == SessionActive {
			return nil
		}
		if g.state != GrantIssued {
			return ErrDenied
		}
		if sample != nil && sample.wallHigh.After(at) {
			if _, err := p.RedemptionDeadline(sample.wallHigh); err != nil {
				return err
			}
		}
		deadline, err := p.RedemptionDeadline(at)
		if err != nil {
			return err
		}
		if !deadline.After(at) || deadline.After(g.midnight) {
			return ErrDenied
		}
		if sample != nil {
			allowance := deadline.Sub(at)
			if sample.BootBefore > time.Duration(math.MaxInt64)-allowance {
				return errInvalidTiming
			}
			bootDeadline := sample.BootBefore + allowance
			// A tiny allowance may have ended inside the sample bracket.
			if bootDeadline <= sample.BootAfter {
				return ErrDenied
			}
			g.bootID, g.bootStarted, g.bootDeadline = sample.BootID, sample.BootBefore, bootDeadline
		}
		g.state, g.session = GrantRedeemed, SessionActive
		g.redeemedAt, g.deadline = at, deadline
		return nil
	}
}

// Admit reports whether the specified member may access the specified resource
// through this grant at the supplied time.
func (s *Store) Admit(id GrantID, member, resource string, at time.Time) bool {
	status, err := s.Status(id, member, resource, at)
	return err == nil && status.Session == SessionActive
}

// Status evaluates expiry and returns a snapshot scoped to the supplied member
// and resource.
func (s *Store) Status(id GrantID, member, resource string, at time.Time) (Status, error) {
	return s.access(id, member, resource, at, nil)
}

// Terminate forfeits an active session. Forfeited and expired sessions retain
// their terminal states on retries.
func (s *Store) Terminate(id GrantID, member, resource string, at time.Time) (Status, error) {
	return s.access(id, member, resource, at, terminate)
}

func terminate(g *grant, at time.Time) error {
	if g.state != GrantRedeemed {
		return ErrDenied
	}
	if g.session == SessionActive {
		g.session, g.terminalAt = SessionForfeited, at
	}
	return nil
}

func (s *Store) access(id GrantID, member, resource string, at time.Time, action grantAction) (Status, error) {
	if !s.ready() {
		return Status{}, ErrDenied
	}
	at = at.UTC()
	if !validRequest(member, resource, at) {
		return Status{}, ErrInvalidInput
	}
	return access(s.policy, s.update, id, member, resource, at, nil, action)
}

func access(p policy.Policy, update grantUpdate, id GrantID, member, resource string, at time.Time, sample *clockView, action grantAction) (Status, error) {
	if id.Member != member || id.Resource != resource {
		return Status{}, ErrDenied
	}
	day, err := p.CalendarDay(policyWall(at, sample))
	if err != nil {
		return Status{}, err
	}
	var status Status
	err = update(memberDay{member: member, day: id.Day}, func(current *grant) (*grant, error) {
		if current == nil {
			return nil, ErrDenied
		}
		next := *current
		if err := next.evaluate(p, id, day, at, sample); err != nil {
			return nil, err
		}
		if action != nil {
			if err := action(&next, at); err != nil {
				return &next, err
			}
		}
		status = next.status(at, sample)
		return &next, nil
	})
	if err != nil {
		return Status{}, err
	}
	return status, nil
}

func (g *grant) evaluate(p policy.Policy, id GrantID, day policy.Date, at time.Time, sample *clockView) error {
	if g.id != id || !g.valid(p) {
		return ErrDenied
	}
	if g.session == SessionActive && sample != nil {
		if !g.validElapsed() || !sample.matchesRedemption(g) {
			return errInvalidTiming
		}
		if sample.BootAfter >= g.bootDeadline {
			g.session, g.terminalAt, g.clockTerminal = SessionExpired, at, terminalElapsed
			return nil
		}
	}
	wall := policyWall(at, sample)
	dayEnded := day != g.id.Day || !wall.Before(g.midnight)
	if at.Before(g.issuedAt) || (!g.redeemedAt.IsZero() && at.Before(g.redeemedAt)) {
		// Even when the realtime sample precedes redemption, the durable
		// high water can prove the original wall deadline already passed.
		if sample == nil || g.session != SessionActive || wall.Before(g.redeemedAt) ||
			(!dayEnded && wall.Before(g.deadline)) {
			return ErrDenied
		}
	}
	if g.state == GrantIssued && dayEnded {
		g.state, g.terminalAt = GrantExpired, wall
	}
	if g.session == SessionActive && (dayEnded || !wall.Before(g.deadline)) {
		g.session, g.terminalAt = SessionExpired, wall
	}
	return nil
}

func (c clockView) matchesRedemption(g *grant) bool {
	if g.bootID != c.BootID || g.bootStarted < c.baseline.BootBefore || g.bootStarted > c.BootBefore {
		return false
	}
	// The stored elapsed start is the earlier bracket endpoint. The
	// midpoint used to validate the redeeming observation could be up to
	// half the maximum bracket width later.
	earliestPrediction := c.baseline.Wall.Add(g.bootStarted - c.baseline.Midpoint())
	return !g.redeemedAt.Before(earliestPrediction.Add(-clockTolerance)) &&
		!g.redeemedAt.After(earliestPrediction.Add(clockTolerance+clock.MaxSampleSpan/2))
}

func (g *grant) validElapsed() bool {
	return clock.ValidBootID(g.bootID) && g.bootStarted >= 0 && g.bootDeadline > g.bootStarted &&
		g.bootDeadline-g.bootStarted == g.deadline.Sub(g.redeemedAt)
}

func (g *grant) valid(p policy.Policy) bool {
	if g.issuedAt.IsZero() || !g.midnight.After(g.issuedAt) {
		return false
	}
	issuedDay, dayErr := p.CalendarDay(g.issuedAt)
	midnight, midnightErr := p.NextLocalMidnight(g.issuedAt)
	if dayErr != nil || midnightErr != nil || issuedDay != g.id.Day || !midnight.Equal(g.midnight) {
		return false
	}
	terminalDay, err := p.CalendarDay(g.terminalAt)
	ended := err == nil && !g.terminalAt.IsZero() && (terminalDay != g.id.Day || !g.terminalAt.Before(g.midnight))
	switch g.state {
	case GrantIssued, GrantExpired:
		if g.session != SessionNone || !g.redeemedAt.IsZero() || !g.deadline.IsZero() {
			return false
		}
		if g.state == GrantExpired {
			return ended && !g.terminalAt.Before(g.issuedAt)
		}
		return g.terminalAt.IsZero()
	case GrantRedeemed:
		if g.redeemedAt.IsZero() || g.redeemedAt.Before(g.issuedAt) ||
			!g.deadline.After(g.redeemedAt) || g.deadline.After(g.midnight) {
			return false
		}
		day, dayErr := p.CalendarDay(g.redeemedAt)
		deadline, err := p.RedemptionDeadline(g.redeemedAt)
		if dayErr != nil || day != g.id.Day || err != nil || !g.deadline.Equal(deadline) {
			return false
		}
		switch g.session {
		case SessionActive:
			return g.terminalAt.IsZero()
		case SessionExpired:
			if g.clockTerminal == terminalElapsed {
				return clock.ValidWall(g.terminalAt) && g.validElapsed()
			}
			return !g.terminalAt.IsZero() && !g.terminalAt.Before(g.redeemedAt) &&
				(ended || !g.terminalAt.Before(g.deadline))
		case SessionForfeited:
			if g.clockTerminal == terminalFault {
				return g.terminalAt.IsZero() || clock.ValidWall(g.terminalAt)
			}
			if g.clockTerminal == terminalMigration {
				return g.terminalAt.IsZero() && g.bootID == ""
			}
			if g.clockTerminal == terminalService {
				return g.terminalAt.IsZero() && g.validElapsed()
			}
			return !g.terminalAt.IsZero() && !g.terminalAt.Before(g.redeemedAt) &&
				!ended && g.terminalAt.Before(g.deadline)
		}
	default:
		return false
	}
	return false
}

func (g *grant) status(at time.Time, sample *clockView) Status {
	status := Status{Grant: g.state, Session: g.session, RedeemedAt: g.redeemedAt, Deadline: g.deadline}
	if g.session == SessionActive {
		status.Remaining = g.deadline.Sub(policyWall(at, sample))
		if sample != nil {
			status.Remaining = min(status.Remaining, g.bootDeadline-sample.BootAfter)
		}
	}
	return status
}

// policyWall keeps an observed cutoff or deadline from reopening on a
// subsequent tolerated wall-clock rollback.
func policyWall(at time.Time, sample *clockView) time.Time {
	if sample != nil {
		return sample.wallHigh
	}
	return at
}

func validIdentities(member, resource string) bool {
	return strings.TrimSpace(member) != "" && strings.TrimSpace(resource) != ""
}

// Preserve the original timestamp-based API for the deterministic memory store.
func validRequest(member, resource string, at time.Time) bool {
	return !at.IsZero() && validIdentities(member, resource)
}
