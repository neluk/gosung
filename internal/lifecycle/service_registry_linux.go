package lifecycle

import (
	"database/sql"
	"errors"
)

type Diagnostics struct {
	State          string       `json:"state"`
	Marker         string       `json:"marker"`
	Clock          *ClockStatus `json:"clock,omitempty"`
	StorageHealthy bool         `json:"storage_healthy"`
}

// Diagnostics reports only administrative state. A failing read stays visible
// even if the interlock itself is unreadable.
func (s *Service) Diagnostics() Diagnostics {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := Diagnostics{State: s.State().String(), Marker: "UNKNOWN"}
	if s.closed {
		return result
	}
	marker, err := s.safetyMarker()
	if err == nil {
		result.Marker = string(marker.state)
		var status ClockStatus
		status, err = s.store.ClockStatus()
		if err == nil {
			result.Clock = &status
			result.StorageHealthy = true
			if s.State() != ServiceLocked && (status.Locked || !status.Initialized) {
				err = ErrClockFault
			}
		}
	}
	if err != nil {
		_ = s.handleFailure(err)
		result.State = s.State().String()
		if marker, readErr := s.safetyMarker(); readErr == nil {
			result.Marker = string(marker.state)
		}
	}
	return result
}

// EnrollResource is reserved for authenticated administration. Bindings are
// immutable. An exact retry succeeds without adding a second event.
func (s *Service) EnrollResource(resource Resource, actor uint32) error {
	if !resource.valid() {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.shuttingDown || s.State() == ServiceDraining {
		return ErrServiceLocked
	}
	return s.registryTransaction(func(tx *sql.Tx) (error, error) {
		if _, err := loadSafety(tx); err != nil {
			return nil, err
		}
		return enrollResource(tx, resource, actor)
	})
}

func (s *Service) InspectResource(id string) (Resource, error) {
	if !ValidResourceID(id) {
		return Resource{}, ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Resource{}, ErrServiceLocked
	}
	var resource Resource
	err := s.registryTransaction(func(tx *sql.Tx) (error, error) {
		var err error
		resource, err = loadResource(tx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDenied, nil
		}
		return nil, err
	})
	if err != nil {
		return Resource{}, err
	}
	return resource, nil
}

func (s *Service) registryTransaction(work func(*sql.Tx) (error, error)) error {
	if err := s.verifyOwnership(); err != nil {
		return s.handleFailure(err)
	}
	return s.handleFailure(s.store.sqlite.transact(work))
}

func (s *Service) IssueSimulated(member, resource string, actor uint32) (GrantID, error) {
	if !ValidResourceID(resource) {
		return GrantID{}, ErrInvalidInput
	}
	return authorize(s, func(store *DurableStore) (GrantID, error) {
		return store.issueEligible(member, resource, &actor)
	})
}

// RevokeBy removes access without consulting a potentially faulted clock.
// The existing deadline and daily key remain in force for audit purposes.
func (s *Service) RevokeBy(id GrantID, actor uint32) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Status{}, ErrServiceLocked
	}
	if err := s.store.validateScope(id, id.Member, id.Resource); err != nil {
		return Status{}, err
	}
	var status Status
	err := s.registryTransaction(func(tx *sql.Tx) (error, error) {
		g, err := loadGrant(tx, memberDay{member: id.Member, day: id.Day})
		if err != nil {
			return nil, err
		}
		if g != nil && !g.validPersisted(s.store.policy) {
			return nil, errPersistedGrant
		}
		if g == nil || g.id != id || g.state != GrantRedeemed {
			return ErrDenied, nil
		}
		if g.session == SessionActive {
			g.session, g.clockTerminal = SessionForfeited, terminalService
			if err := saveGrant(tx, g, false); err != nil {
				return nil, err
			}
		}
		status = Status{Grant: g.state, Session: g.session, RedeemedAt: g.redeemedAt, Deadline: g.deadline}
		return nil, auditGrantAction(tx, "revoked", actor, id)
	})
	if err != nil {
		return Status{}, err
	}
	return status, nil
}

type AdapterOperation uint8

const (
	AdapterRedeem AdapterOperation = iota + 1
	AdapterStatus
	AdapterTerminate
)

// AdapterSession checks the binding and grant in the same clock-validated
// transaction. peer is the UID authenticated by the Unix transport.
func (s *Service) AdapterSession(peer uint32, id GrantID, operation AdapterOperation) (Status, error) {
	if peer == 0 || peer == ^uint32(0) || !ValidResourceID(id.Resource) {
		return Status{}, ErrAdapterDenied
	}
	var action grantAction
	switch operation {
	case AdapterRedeem, AdapterStatus:
	case AdapterTerminate:
		action = terminate
	default:
		return Status{}, ErrInvalidInput
	}
	return authorize(s, func(store *DurableStore) (Status, error) {
		return store.accessAs(id, id.Member, id.Resource, operation == AdapterRedeem, action, &peer)
	})
}
