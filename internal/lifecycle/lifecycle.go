// Package lifecycle tracks Gosung grants and sessions in memory.
package lifecycle

import (
	"errors"
	"strings"
	"sync"
	"time"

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

// Store serializes reward transitions. Construct it with New and use it by
// pointer. All time inputs must come from a trusted caller.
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
	id         GrantID
	issuedAt   time.Time
	midnight   time.Time
	state      GrantState
	session    SessionState
	redeemedAt time.Time
	deadline   time.Time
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
	if s == nil || s.grants == nil {
		return GrantID{}, ErrDenied
	}
	at = at.UTC()
	day, err := s.policy.CalendarDay(at)
	if err != nil {
		return GrantID{}, err
	}
	id := GrantID{Member: member, Resource: resource, Day: day}
	key := memberDay{member: member, day: day}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.grants[key]; ok {
		if err := existing.evaluate(s.policy, id, day, at); err != nil {
			return GrantID{}, err
		}
		return id, nil
	}
	midnight, err := s.policy.NextLocalMidnight(at)
	if err != nil {
		return GrantID{}, err
	}
	if !midnight.After(at) {
		return GrantID{}, ErrDenied
	}
	s.grants[key] = &grant{id: id, issuedAt: at, midnight: midnight, state: GrantIssued, session: SessionNone}
	return id, nil
}

// Redeem starts the sole session for a grant. An active retry returns the
// original redemption time and deadline with updated remaining time.
func (s *Store) Redeem(id GrantID, member, resource string, at time.Time) (Status, error) {
	if s == nil {
		return Status{}, ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at = at.UTC()
	g, err := s.lookup(id, member, resource, at)
	if err != nil {
		return Status{}, err
	}
	if g.session == SessionActive {
		return g.status(at), nil
	}
	if g.state != GrantIssued {
		return Status{}, ErrDenied
	}
	deadline, err := s.policy.RedemptionDeadline(at)
	if err != nil {
		return Status{}, err
	}
	if !deadline.After(at) || deadline.After(g.midnight) {
		return Status{}, ErrDenied
	}
	g.state, g.session = GrantRedeemed, SessionActive
	g.redeemedAt, g.deadline = at, deadline
	return g.status(at), nil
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
	if s == nil {
		return Status{}, ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at = at.UTC()
	g, err := s.lookup(id, member, resource, at)
	if err != nil {
		return Status{}, err
	}
	return g.status(at), nil
}

// Terminate forfeits an active session. Forfeited and expired sessions retain
// their terminal states on retries.
func (s *Store) Terminate(id GrantID, member, resource string, at time.Time) (Status, error) {
	if s == nil {
		return Status{}, ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at = at.UTC()
	g, err := s.lookup(id, member, resource, at)
	if err != nil {
		return Status{}, err
	}
	if g.state != GrantRedeemed {
		return Status{}, ErrDenied
	}
	if g.session == SessionActive {
		g.session = SessionForfeited
	}
	return g.status(at), nil
}

// lookup requires the store lock and evaluates expiry for a matching grant.
func (s *Store) lookup(id GrantID, member, resource string, at time.Time) (*grant, error) {
	if !validRequest(member, resource, at) {
		return nil, ErrInvalidInput
	}
	if id.Member != member || id.Resource != resource {
		return nil, ErrDenied
	}
	day, err := s.policy.CalendarDay(at)
	if err != nil {
		return nil, err
	}
	g := s.grants[memberDay{member: member, day: id.Day}]
	if err := g.evaluate(s.policy, id, day, at); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *grant) evaluate(p policy.Policy, id GrantID, day policy.Date, at time.Time) error {
	if g == nil || g.id != id || !g.valid(p) || at.Before(g.issuedAt) ||
		(!g.redeemedAt.IsZero() && at.Before(g.redeemedAt)) {
		return ErrDenied
	}
	dayEnded := day != g.id.Day || !at.Before(g.midnight)
	if g.state == GrantIssued && dayEnded {
		g.state = GrantExpired
	}
	if g.session == SessionActive && (dayEnded || !at.Before(g.deadline)) {
		g.session = SessionExpired
	}
	return nil
}

func (g *grant) valid(p policy.Policy) bool {
	if g.issuedAt.IsZero() || !g.midnight.After(g.issuedAt) {
		return false
	}
	switch g.state {
	case GrantIssued, GrantExpired:
		return g.session == SessionNone && g.redeemedAt.IsZero() && g.deadline.IsZero()
	case GrantRedeemed:
		if g.session != SessionActive && g.session != SessionExpired && g.session != SessionForfeited {
			return false
		}
		if g.redeemedAt.IsZero() || g.redeemedAt.Before(g.issuedAt) ||
			!g.deadline.After(g.redeemedAt) || g.deadline.After(g.midnight) {
			return false
		}
		deadline, err := p.RedemptionDeadline(g.redeemedAt)
		return err == nil && g.deadline.Equal(deadline)
	default:
		return false
	}
}

func (g *grant) status(at time.Time) Status {
	status := Status{Grant: g.state, Session: g.session, RedeemedAt: g.redeemedAt, Deadline: g.deadline}
	if g.session == SessionActive {
		status.Remaining = g.deadline.Sub(at)
	}
	return status
}

func validRequest(member, resource string, at time.Time) bool {
	return !at.IsZero() && strings.TrimSpace(member) != "" && strings.TrimSpace(resource) != ""
}
