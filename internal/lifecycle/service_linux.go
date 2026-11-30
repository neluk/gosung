package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"gosung/internal/clock"
	"gosung/internal/lease"
	"gosung/internal/policy"
)

var (
	ErrServiceLocked    = errors.New("service safety interlock denies authorization")
	ErrServiceOwnership = errors.New("exclusive service ownership unavailable")
	ErrQuiescence       = errors.New("authorization quiescence could not be established")
)

type ServiceState uint32

const (
	ServiceLocked ServiceState = iota
	ServiceReady
	ServiceDraining
)

func (s ServiceState) String() string {
	switch s {
	case ServiceReady:
		return "READY"
	case ServiceDraining:
		return "DRAINING"
	default:
		return "LOCKED"
	}
}

// AuthorizationQuiescer establishes that every authorization already issued by
// the service is unusable. It runs after authorization operations have drained.
// This interface supplies the shutdown boundary for future external enforcement.
type AuthorizationQuiescer interface {
	Quiesce(context.Context) error
}

// Service is the boundary for all service-facing grant and access operations.
// Only trusted hosting code may hold a Service or call its administrative methods.
// Future request handlers must use its gated operations and must synchronize
// any external publication and enforcement with the shutdown quiescence contract.
type Service struct {
	mu           sync.Mutex
	state        atomic.Uint32
	generation   string
	store        *DurableStore
	owner        *serviceOwnership
	shuttingDown bool
	closed       bool
	closeErr     error
}

// OpenService opens an existing database and attempts automatic startup. A
// non-nil service with an error is LOCKED and retains ownership for diagnostics
// and explicit recovery. The caller owns that handle and must close it.
func OpenService(path string, p policy.Policy) (*Service, error) {
	return OpenServiceWithClock(path, p, clock.Native{}, false)
}

// CreateService explicitly provisions a new database. Successful provisioning
// returns a LOCKED service. Trusted Recover is required to initialize it.
func CreateService(path string, p policy.Policy) (*Service, error) {
	return OpenServiceWithClock(path, p, clock.Native{}, true)
}

// OpenServiceWithClock accepts a trusted in-process clock for embedding and
// deterministic integration tests. Provision explicitly to create the database.
func OpenServiceWithClock(path string, p policy.Policy, source clock.Source, provision bool) (*Service, error) {
	return openService(path, p, source, provision)
}

func openService(path string, p policy.Policy, source clock.Source, create bool) (*Service, error) {
	s, err := prepareService(path, p, source, create)
	if err != nil {
		return nil, err
	}
	err = s.start()
	if create && err == ErrServiceLocked {
		err = nil
	}
	return s, err
}

func prepareService(path string, p policy.Policy, source clock.Source, create bool) (*Service, error) {
	if source == nil {
		return nil, ErrInvalidInput
	}
	identity, err := p.StorageIdentity()
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("%w: empty SQLite path", ErrStorage)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve service database: %w", ErrStorage, err)
	}
	owner, err := acquireServiceOwnership(absolute)
	if err != nil {
		return nil, err
	}
	file, err := owner.lockDatabase(absolute, create)
	if err != nil {
		_ = owner.close()
		return nil, err
	}
	store, err := openSQLiteFile(absolute, file, identity, p, source, create, true)
	if err != nil {
		_ = owner.close()
		return nil, err
	}
	return &Service{store: store, owner: owner}, nil
}

func (s *Service) State() ServiceState {
	return ServiceState(s.state.Load())
}

func (s *Service) verifyOwnership() error {
	if err := s.owner.verify(); err != nil {
		return err
	}
	file, err := serviceDatabaseFile(s.store.sqlite.path)
	if err != nil {
		return err
	}
	if !os.SameFile(file, s.store.sqlite.file) {
		return fmt.Errorf("%w: service database was replaced", ErrStorage)
	}
	return nil
}

func (s *Service) safetyMarker() (safetyMarker, error) {
	if err := s.verifyOwnership(); err != nil {
		return safetyMarker{}, err
	}
	var marker safetyMarker
	err := s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
		var err error
		marker, err = loadSafety(tx)
		return nil, err
	})
	return marker, err
}

func (s *Service) start() error {
	marker, err := s.safetyMarker()
	if err != nil {
		return s.lockAfterFailure(err, safetyStorageFailure)
	}
	if marker.state == safetyClean {
		// Consume CLEAN before a clock fault can be detected. A failed
		// clock-fault commit during startup must not leave reusable CLEAN.
		pending, err := s.reserveStartup(marker)
		if err != nil {
			return s.handleFailure(err)
		}
		return s.activate(pending, safetyStarted, marker.boot, nil)
	}
	faultEvent := safetyUnsafeRestart
	if marker.state != safetyRunning {
		faultEvent = ""
		var active bool
		err := s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
			var err error
			active, err = hasActiveSessions(tx)
			return nil, err
		})
		if err != nil {
			return s.handleFailure(err)
		}
		if active {
			faultEvent = safetyUnverified
		}
	}
	if faultEvent != "" {
		if err := s.recordFault(faultEvent); err != nil {
			return errors.Join(ErrServiceLocked, err)
		}
	}
	// Even a locked service checks an existing baseline for a changed boot
	// or other clock fault. This path never creates a clock baseline.
	if err := s.store.CheckClock(); err != nil && !errors.Is(err, ErrClockUninitialized) {
		return s.handleFailure(err)
	}
	if faultEvent == safetyUnverified {
		return errors.Join(ErrServiceLocked, errSafetyState)
	}
	return ErrServiceLocked
}

func (s *Service) reserveStartup(clean safetyMarker) (safetyMarker, error) {
	var pending safetyMarker
	err := s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
		current, err := loadSafety(tx)
		if err != nil {
			return nil, err
		}
		if current != clean {
			return nil, errSafetyState
		}
		pending, err = transitionSafety(tx, clean, safetyStarting, nil)
		return nil, err
	})
	return pending, err
}

// Recover initializes an uninitialized service or explicitly recovers a
// faulted service. It must be called through trusted administration.
func (s *Service) Recover() error {
	return s.recover(nil, "")
}

// InitializeBy and RecoverBy are for the authenticated administrator transport.
// The caller supplies the UID verified by the kernel.
func (s *Service) InitializeBy(uid uint32) error {
	return s.recover(&uid, safetyInitialized)
}

func (s *Service) RecoverBy(uid uint32) error {
	return s.recover(&uid, safetyRecovered)
}

func (s *Service) recover(actor *uint32, requested safetyEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.shuttingDown || s.State() != ServiceLocked {
		return ErrServiceLocked
	}
	marker, err := s.safetyMarker()
	if err != nil {
		return s.lockAfterFailure(err, safetyStorageFailure)
	}
	event := safetyRecovered
	if marker.state == safetyUninitialized {
		event = safetyInitialized
	}
	if requested != "" && requested != event {
		return ErrDenied
	}
	// A previous failure may have prevented the durable fault transition.
	if marker.state == safetyRunning || marker.state == safetyClean {
		if err := s.recordFault(safetyStorageFailure); err != nil {
			return errors.Join(ErrServiceLocked, err)
		}
		marker, err = s.safetyMarker()
		if err != nil {
			return s.lockAfterFailure(err, safetyStorageFailure)
		}
	}
	return s.activate(marker, event, "", actor)
}

func (s *Service) activate(marker safetyMarker, event safetyEvent, boot string, actor *uint32) error {
	running, err := s.clockTransition(marker, event, boot, actor)
	if err == nil {
		err = s.verifyOwnership()
	}
	if err != nil {
		return s.handleFailure(err)
	}
	s.store.sqlite.running = running
	s.generation = lease.NewToken()
	s.state.Store(uint32(ServiceReady))
	return nil
}

func (s *Service) clockTransition(marker safetyMarker, event safetyEvent, boot string, actor *uint32) (safetyMarker, error) {
	var next safetyMarker
	recoverClock := event == safetyInitialized || event == safetyRecovered
	err := s.store.sqlite.withClockPrepared(recoverClock, func(tx *sql.Tx) error {
		current, err := loadSafety(tx)
		if err != nil {
			return err
		}
		if current != marker {
			return errSafetyState
		}
		if err := verifyRegistry(tx); err != nil {
			return err
		}
		if recoverClock || event == safetyShutdown {
			if err := verifySQLiteIntegrity(tx); err != nil {
				return err
			}
		}
		if recoverClock {
			if err := verifyServiceGrants(tx, s.store.policy, nil); err != nil {
				return err
			}
			return forfeitServiceSessions(tx)
		}
		return nil
	}, func(tx *sql.Tx, sample clockView) (error, error) {
		if boot != "" && boot != sample.BootID {
			return nil, errSafetyState
		}
		if err := verifyServiceGrants(tx, s.store.policy, &sample); err != nil {
			if errors.Is(err, errInvalidTiming) {
				return err, nil
			}
			return nil, err
		}
		if err := s.verifyOwnership(); err != nil {
			return nil, err
		}
		var err error
		next, err = transitionSafety(tx, marker, event, &sample)
		if err == nil && actor != nil {
			_, err = tx.Exec("INSERT INTO admin_events (kind, actor_uid, service_event_id) VALUES (?, ?, ?)", event, *actor, next.event)
		}
		return nil, err
	})
	return next, err
}

func (s *Service) recordFault(event safetyEvent) error {
	if err := s.verifyOwnership(); err != nil {
		return err
	}
	return s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
		marker, err := loadSafety(tx)
		if err != nil {
			return nil, err
		}
		if err := forfeitServiceSessions(tx); err != nil {
			return nil, err
		}
		if marker.state == safetyFaulted {
			return nil, nil
		}
		_, err = transitionSafety(tx, marker, event, nil)
		return nil, err
	})
}

func (s *Service) lockAfterFailure(cause error, event safetyEvent) error {
	s.state.Store(uint32(ServiceLocked))
	return errors.Join(ErrServiceLocked, cause, s.recordFault(event))
}

func (s *Service) handleFailure(err error) error {
	switch {
	case errors.Is(err, ErrClockFault), errors.Is(err, ErrClockUninitialized):
		return s.lockAfterFailure(err, safetyClockFault)
	case errors.Is(err, ErrStorage), errors.Is(err, ErrServiceOwnership):
		return s.lockAfterFailure(err, safetyStorageFailure)
	}
	return err
}

func authorize[T any](s *Service, work func(*DurableStore) (T, error)) (T, error) {
	var zero T
	if s.State() != ServiceReady {
		return zero, ErrServiceLocked
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State() != ServiceReady {
		return zero, ErrServiceLocked
	}
	if err := s.verifyOwnership(); err != nil {
		return zero, s.handleFailure(err)
	}
	result, err := work(s.store)
	if err == nil {
		err = s.verifyOwnership()
	}
	if err != nil {
		return zero, s.handleFailure(err)
	}
	return result, nil
}

func (s *Service) IssueEligible(member, resource string) (GrantID, error) {
	return authorize(s, func(store *DurableStore) (GrantID, error) {
		return store.IssueEligible(member, resource)
	})
}

func (s *Service) Redeem(id GrantID, member, resource string) (Status, error) {
	return authorize(s, func(store *DurableStore) (Status, error) {
		return store.Redeem(id, member, resource)
	})
}

func (s *Service) Status(id GrantID, member, resource string) (Status, error) {
	return authorize(s, func(store *DurableStore) (Status, error) {
		return store.Status(id, member, resource)
	})
}

func (s *Service) Admit(id GrantID, member, resource string) bool {
	ok, _ := authorize(s, func(store *DurableStore) (bool, error) {
		status, err := store.Status(id, member, resource)
		return status.Session == SessionActive, err
	})
	return ok
}

// Inspect reports durable diagnostics with zero remaining authorization time.
func (s *Service) Inspect(id GrantID, member, resource string) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Status{}, ErrServiceLocked
	}
	if err := s.verifyOwnership(); err != nil {
		return Status{}, s.handleFailure(err)
	}
	status, err := s.store.Inspect(id, member, resource)
	return status, s.handleFailure(err)
}

func (s *Service) ClockStatus() (ClockStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ClockStatus{}, ErrServiceLocked
	}
	if err := s.verifyOwnership(); err != nil {
		return ClockStatus{}, s.handleFailure(err)
	}
	status, err := s.store.ClockStatus()
	if err == nil && s.State() != ServiceLocked && (status.Locked || !status.Initialized) {
		err = ErrClockFault
	}
	return status, s.handleFailure(err)
}

// Terminate can remove access while draining. When locked it can only confirm
// a terminal state. Its result never carries authorization.
func (s *Service) Terminate(id GrantID, member, resource string) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Status{}, ErrServiceLocked
	}
	if err := s.verifyOwnership(); err != nil {
		return Status{}, s.handleFailure(err)
	}
	var status Status
	var err error
	if s.State() == ServiceLocked {
		status, err = s.store.Inspect(id, member, resource)
		if err == nil && status.Session != SessionExpired && status.Session != SessionForfeited {
			return Status{}, ErrServiceLocked
		}
	} else {
		status, err = s.store.access(id, member, resource, false, terminate)
	}
	return status, s.handleFailure(err)
}

// Shutdown drains authorization, verifies quiescence and durable state, and
// commits CLEAN before releasing ownership. On failure it stays locked.
func (s *Service) Shutdown(ctx context.Context, quiescer AuthorizationQuiescer) error {
	s.mu.Lock()
	if s.State() != ServiceReady {
		s.mu.Unlock()
		return ErrServiceLocked
	}
	s.state.Store(uint32(ServiceDraining))
	s.shuttingDown = true
	s.mu.Unlock()

	err := ErrQuiescence
	if quiescer != nil && ctx != nil {
		err = ctx.Err()
		if err == nil {
			err = quiescer.Quiesce(ctx)
		}
		if err == nil {
			err = ctx.Err()
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.shuttingDown = false }()
	if s.State() != ServiceDraining {
		return ErrServiceLocked
	}
	if err != nil {
		return s.lockAfterFailure(errors.Join(ErrQuiescence, err), safetyQuiescenceFailed)
	}
	if err := s.verifyOwnership(); err != nil {
		return s.handleFailure(err)
	}
	marker := s.store.sqlite.running
	_, err = s.clockTransition(marker, safetyShutdown, marker.boot, nil)
	if err != nil {
		return s.handleFailure(err)
	}
	return s.close()
}

// Close releases ownership without certifying a clean shutdown. A RUNNING
// marker is left in place. Close during quiescence is rejected.
func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	if s.shuttingDown {
		return ErrServiceLocked
	}
	s.state.Store(uint32(ServiceLocked))
	return s.close()
}

func (s *Service) close() error {
	s.closed = true
	s.closeErr = errors.Join(s.store.Close(), s.owner.close())
	return s.closeErr
}
