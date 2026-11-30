package lifecycle

import (
	"database/sql"
	"errors"
	"sync"

	"gosung/internal/policy"
)

// DurableStore serializes SQLite reward transitions around trusted clock
// observations. Construct it with OpenSQLite or OpenSQLiteWithClock.
type DurableStore struct {
	policy    policy.Policy
	sqlite    *sqliteStore
	closeOnce sync.Once
	closeErr  error
}

func (s *DurableStore) ready() bool {
	return s != nil && s.sqlite != nil
}

// Close releases the SQLite connection. A closed store denies access.
func (s *DurableStore) Close() error {
	if !s.ready() {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closeErr = s.sqlite.db.Close()
		releaseClockGuard(s.sqlite.guard)
	})
	return s.closeErr
}

// IssueEligible records eligibility supplied by trusted internal code.
func (s *DurableStore) IssueEligible(member, resource string) (GrantID, error) {
	if !validIdentities(member, resource) {
		return GrantID{}, ErrInvalidInput
	}
	if !s.ready() {
		return GrantID{}, ErrDenied
	}
	var id GrantID
	err := s.sqlite.withClock(false, func(tx *sql.Tx, sample clockView) (error, error) {
		var decision error
		op := grantTransaction{tx: tx}
		id, decision = issue(s.policy, op.update, member, resource, sample.Wall, &sample)
		return decision, op.failure
	})
	if err != nil {
		return GrantID{}, err
	}
	return id, nil
}

// Redeem starts the sole session for a grant using the trusted observation.
func (s *DurableStore) Redeem(id GrantID, member, resource string) (Status, error) {
	return s.access(id, member, resource, true, nil)
}

// Admit reports access based on a committed, clock-validated transaction.
func (s *DurableStore) Admit(id GrantID, member, resource string) bool {
	status, err := s.Status(id, member, resource)
	return err == nil && status.Session == SessionActive
}

// Status evaluates expiry and returns a clock-validated snapshot.
func (s *DurableStore) Status(id GrantID, member, resource string) (Status, error) {
	return s.access(id, member, resource, false, nil)
}

// Terminate forfeits an active session. During a durable lockdown a matching
// already-terminal session can still be retrieved.
func (s *DurableStore) Terminate(id GrantID, member, resource string) (Status, error) {
	status, err := s.access(id, member, resource, false, terminate)
	if !errors.Is(err, ErrClockFault) {
		return status, err
	}
	status, err = s.Inspect(id, member, resource)
	if err != nil {
		return Status{}, err
	}
	if status.Session == SessionExpired || status.Session == SessionForfeited {
		return status, nil
	}
	return Status{}, ErrClockFault
}

// Inspect returns the persisted state without clock reconciliation. Its
// Remaining value is always zero. It can be used during lockdown for diagnostics.
func (s *DurableStore) Inspect(id GrantID, member, resource string) (Status, error) {
	if err := s.validateScope(id, member, resource); err != nil {
		return Status{}, err
	}
	var status Status
	err := s.sqlite.transact(func(tx *sql.Tx) (error, error) {
		current, err := loadGrant(tx, memberDay{member: member, day: id.Day})
		if err != nil {
			return nil, err
		}
		if current == nil || current.id != id || !current.valid(s.policy) {
			return ErrDenied, nil
		}
		status = Status{
			Grant: current.state, Session: current.session, RedeemedAt: current.redeemedAt, Deadline: current.deadline,
		}
		return nil, nil
	})
	if err != nil {
		return Status{}, err
	}
	return status, nil
}

func (s *DurableStore) validateScope(id GrantID, member, resource string) error {
	if !s.ready() {
		return ErrDenied
	}
	if !validIdentities(member, resource) {
		return ErrInvalidInput
	}
	if id.Member != member || id.Resource != resource {
		return ErrDenied
	}
	return nil
}

func (s *DurableStore) access(id GrantID, member, resource string, start bool, action grantAction) (Status, error) {
	if err := s.validateScope(id, member, resource); err != nil {
		return Status{}, err
	}
	var status Status
	err := s.sqlite.withClock(false, func(tx *sql.Tx, sample clockView) (error, error) {
		apply := action
		if start {
			apply = redeem(s.policy, &sample)
		}
		op := grantTransaction{tx: tx}
		var decision error
		status, decision = access(s.policy, op.update, id, member, resource, sample.Wall, &sample, apply)
		return decision, op.failure
	})
	if err != nil {
		return Status{}, err
	}
	status.Deadline = status.Deadline.UTC()
	return status, nil
}

type grantTransaction struct {
	tx      *sql.Tx
	failure error
}

func (g *grantTransaction) update(key memberDay, edit grantEdit) error {
	decision, failure := updateGrant(g.tx, key, edit)
	g.failure = failure
	return decision
}
