// Package lifecycle tracks Gosung grants and sessions.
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

// Store serializes reward transitions. Construct it with New or OpenSQLite and
// use it by pointer. All time inputs must come from a trusted caller.
type Store struct {
	mu     sync.Mutex
	policy policy.Policy
	grants map[memberDay]*grant
	sqlite *sqliteStore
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
	terminalAt time.Time
}

// A grant edit receives the current record and returns its replacement, if any.
// A denial can also return an expiry to persist before reporting the denial.
type grantEdit func(current *grant) (next *grant, decision error)

func (s *Store) ready() bool {
	return s != nil && (s.grants != nil || s.sqlite != nil)
}

func (s *Store) update(key memberDay, edit grantEdit) error {
	if s.sqlite != nil {
		return s.sqlite.update(key, edit)
	}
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
	at = at.UTC()
	day, err := s.policy.CalendarDay(at)
	if err != nil {
		return GrantID{}, err
	}
	id := GrantID{Member: member, Resource: resource, Day: day}
	key := memberDay{member: member, day: day}

	err = s.update(key, func(current *grant) (*grant, error) {
		if current != nil {
			next := *current
			if err := next.evaluate(s.policy, id, day, at); err != nil {
				return nil, err
			}
			return &next, nil
		}
		midnight, err := s.policy.NextLocalMidnight(at)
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
	return s.access(id, member, resource, at, func(g *grant, at time.Time) error {
		if g.session == SessionActive {
			return nil
		}
		if g.state != GrantIssued {
			return ErrDenied
		}
		deadline, err := s.policy.RedemptionDeadline(at)
		if err != nil {
			return err
		}
		if !deadline.After(at) || deadline.After(g.midnight) {
			return ErrDenied
		}
		g.state, g.session = GrantRedeemed, SessionActive
		g.redeemedAt, g.deadline = at, deadline
		return nil
	})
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
	return s.access(id, member, resource, at, func(g *grant, at time.Time) error {
		if g.state != GrantRedeemed {
			return ErrDenied
		}
		if g.session == SessionActive {
			g.session, g.terminalAt = SessionForfeited, at
		}
		return nil
	})
}

func (s *Store) access(id GrantID, member, resource string, at time.Time, action func(*grant, time.Time) error) (Status, error) {
	if !s.ready() {
		return Status{}, ErrDenied
	}
	at = at.UTC()
	if !validRequest(member, resource, at) {
		return Status{}, ErrInvalidInput
	}
	if id.Member != member || id.Resource != resource {
		return Status{}, ErrDenied
	}
	day, err := s.policy.CalendarDay(at)
	if err != nil {
		return Status{}, err
	}
	var status Status
	err = s.update(memberDay{member: member, day: id.Day}, func(current *grant) (*grant, error) {
		if current == nil {
			return nil, ErrDenied
		}
		next := *current
		if err := next.evaluate(s.policy, id, day, at); err != nil {
			return nil, err
		}
		if action != nil {
			if err := action(&next, at); err != nil {
				return &next, err
			}
		}
		status = next.status(at)
		return &next, nil
	})
	if err != nil {
		return Status{}, err
	}
	if s.sqlite != nil {
		status.Deadline = status.Deadline.UTC()
	}
	return status, nil
}

func (g *grant) evaluate(p policy.Policy, id GrantID, day policy.Date, at time.Time) error {
	if g.id != id || !g.valid(p) || at.Before(g.issuedAt) ||
		(!g.redeemedAt.IsZero() && at.Before(g.redeemedAt)) {
		return ErrDenied
	}
	dayEnded := day != g.id.Day || !at.Before(g.midnight)
	if g.state == GrantIssued && dayEnded {
		g.state, g.terminalAt = GrantExpired, at
	}
	if g.session == SessionActive && (dayEnded || !at.Before(g.deadline)) {
		g.session, g.terminalAt = SessionExpired, at
	}
	return nil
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
			return !g.terminalAt.IsZero() && !g.terminalAt.Before(g.redeemedAt) &&
				(ended || !g.terminalAt.Before(g.deadline))
		case SessionForfeited:
			return !g.terminalAt.IsZero() && !g.terminalAt.Before(g.redeemedAt) &&
				!ended && g.terminalAt.Before(g.deadline)
		}
	default:
		return false
	}
	return false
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
