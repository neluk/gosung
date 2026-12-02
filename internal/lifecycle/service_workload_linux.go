package lifecycle

import (
	"database/sql"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

// WorkloadBinding identifies an existing redemption and its issuing authority.
// It carries no admission or lease rights and is only exposed to trusted
// in-process hosting code. The inventory retains no permit or request nonce.
type WorkloadBinding struct {
	InterruptedService
	Scope           lease.Scope
	Session         string
	LeaseGeneration string
}

func (b WorkloadBinding) Valid() bool {
	return lease.ValidToken(b.Installation) && lease.ValidToken(b.Epoch) && clock.ValidBootID(b.BootID) &&
		b.SafetyEvent > 0 && b.Resource.valid() && b.Scope.Valid() && b.Scope.Resource == b.Resource.ID &&
		lease.ValidToken(b.Session) && lease.ValidToken(b.LeaseGeneration)
}

// BindWorkload captures the service's current binding after explicit
// redemption. The actual gate and watchdog still enforce live authorization.
func (s *Service) BindWorkload(scope lease.Scope) (WorkloadBinding, error) {
	if !scope.Valid() {
		return WorkloadBinding{}, ErrInvalidInput
	}
	id := scopeGrantID(scope)
	return authorize(s, func(store *DurableStore) (WorkloadBinding, error) {
		var binding WorkloadBinding
		err := store.sqlite.withAccessClock(func(tx *sql.Tx, sample clockView) (error, error) {
			resource, err := singleWorkloadResource(tx)
			if err != nil {
				return nil, err
			}
			if resource.ID != id.Resource {
				return ErrAdapterDenied, nil
			}
			op := grantTransaction{tx: tx, store: store}
			decision := op.update(memberDay{member: id.Member, day: id.Day}, func(g *grant) (*grant, error) {
				if g == nil || g.id != id || g.session != SessionActive {
					return nil, ErrDenied
				}
				next, err := checkLeaseSession(store, id, g, sample)
				if err != nil {
					return nil, err
				}
				if next.session != SessionActive {
					return &next, ErrDenied
				}
				binding = WorkloadBinding{
					InterruptedService: InterruptedService{
						Installation: s.evidence.installation, Epoch: s.evidence.authorityEpoch,
						BootID: sample.BootID, SafetyEvent: store.sqlite.running.event, Resource: resource,
					},
					Scope: scope, Session: sessionFingerprint(g), LeaseGeneration: s.generation,
				}
				return nil, nil
			})
			return decision, op.failure
		})
		return binding, err
	})
}
