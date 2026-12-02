package lifecycle

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"gosung/internal/policy"
)

// DurableStore is the lower-level SQLite reward core. Use Service for
// service-facing authorization.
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
	return s.issueEligible(member, resource, nil)
}

func (s *DurableStore) issueEligible(member, resource string, simulatedBy *uint32) (GrantID, error) {
	if !validIdentities(member, resource) {
		return GrantID{}, ErrInvalidInput
	}
	if !s.ready() {
		return GrantID{}, ErrDenied
	}
	var id GrantID
	err := s.sqlite.withAccessClock(func(tx *sql.Tx, sample clockView) (error, error) {
		if simulatedBy != nil {
			if decision, failure := checkResource(tx, resource, nil); decision != nil || failure != nil {
				return decision, failure
			}
		}
		var decision error
		op := grantTransaction{tx: tx, store: s}
		id, decision = issue(s.policy, op.update, member, resource, sample.Wall, &sample)
		if simulatedBy != nil && decision == nil && op.failure == nil {
			return nil, auditGrantAction(tx, "simulated_issue", *simulatedBy, id)
		}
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
		key := memberDay{member: member, day: id.Day}
		if s.sqlite.serviceOwned {
			fenced, err := rewardFenced(tx, key)
			if err != nil {
				return nil, err
			}
			if fenced {
				return ErrDenied, nil
			}
		}
		current, err := loadGrant(tx, key)
		if err != nil {
			return nil, err
		}
		if current != nil && s.sqlite.serviceOwned && !current.validPersisted(s.policy) {
			return nil, errPersistedGrant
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
	return s.accessAs(id, member, resource, start, action, nil)
}

func (s *DurableStore) accessAs(id GrantID, member, resource string, start bool, action grantAction, adapter *uint32) (Status, error) {
	if err := s.validateScope(id, member, resource); err != nil {
		return Status{}, err
	}
	var status Status
	err := s.sqlite.withAccessClock(func(tx *sql.Tx, sample clockView) (error, error) {
		if adapter != nil {
			if decision, failure := checkResource(tx, resource, adapter); decision != nil || failure != nil {
				return decision, failure
			}
		}
		apply := action
		if start {
			apply = redeem(s.policy, &sample)
		}
		op := grantTransaction{tx: tx, store: s}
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
	store   *DurableStore
	failure error
}

func (g *grantTransaction) update(key memberDay, edit grantEdit) error {
	decision, failure := g.apply(key, edit)
	g.failure = failure
	return decision
}

func (g *grantTransaction) apply(key memberDay, edit grantEdit) (decision, failure error) {
	if g.store != nil && g.store.sqlite.serviceOwned {
		fenced, err := rewardFenced(g.tx, key)
		if err != nil {
			return nil, err
		}
		if fenced {
			return ErrDenied, nil
		}
	}
	before, err := loadGrant(g.tx, key)
	if err != nil {
		return nil, fmt.Errorf("load grant: %w", err)
	}
	if before != nil && g.store != nil && g.store.sqlite.serviceOwned && !before.validPersisted(g.store.policy) {
		return nil, errPersistedGrant
	}
	next, decision := edit(before)
	if next != nil && (before == nil || *next != *before) {
		if err := saveGrant(g.tx, next, before == nil); err != nil {
			return nil, fmt.Errorf("save grant: %w", err)
		}
		if g.store != nil && g.store.sqlite.trackRedemption && before != nil && before.state == GrantIssued &&
			next.session == SessionActive && decision == nil {
			g.store.sqlite.redemption = consumptionFence{key.member, rewardDay(key), next.id.Resource}
		}
	}
	return decision, nil
}
