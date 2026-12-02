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
	evidence     *securityEvidence
	shuttingDown bool
	closed       bool
	closeErr     error
	reopen       chan struct{}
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
	return openServiceWithRecovery(context.Background(), path, p, source, create, nil)
}

func openServiceWithRecovery(ctx context.Context, path string, p policy.Policy, source clock.Source, create bool,
	verifier InterruptionVerifier,
) (*Service, error) {
	s, err := prepareService(path, p, source, create)
	if err != nil {
		return nil, err
	}
	err = s.startWithRecovery(ctx, verifier)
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
	if create {
		for _, suffix := range []string{evidenceSuffix, evidenceHeadSuffix, evidenceStageSuffix,
			".recovery-1", ".recovery-2", ".recovery-next", ".restore-next", ".recovery-damaged", ".recovery-damaged-journal"} {
			if _, err := os.Lstat(absolute + suffix); !errors.Is(err, os.ErrNotExist) {
				_ = owner.close()
				return nil, errors.Join(ErrStorage, errSecurityEvidence, err)
			}
		}
	}
	file, fileErr := owner.lockDatabase(absolute, create)
	if fileErr != nil && (create || owner.database != nil || !errors.Is(fileErr, os.ErrNotExist)) {
		_ = owner.close()
		return nil, fileErr
	}
	evidence, err := openSecurityEvidence(owner, absolute, identity)
	if err != nil {
		_ = owner.close()
		return nil, errors.Join(ErrStorage, fileErr, err)
	}
	predecessor := evidence.current
	if (fileErr != nil || predecessor.Fence.Member != "") && !predecessor.canRestore() {
		_ = owner.close()
		return nil, errors.Join(ErrStorage, errSecurityEvidence, fileErr)
	}
	if err := evidence.begin("open"); err != nil {
		_ = owner.close()
		return nil, errors.Join(ErrStorage, err)
	}
	var store *DurableStore
	var migration bool
	switch {
	case fileErr != nil || predecessor.Fence.Member != "":
		err = fileErr
	case !create && file.Size() < 100 && predecessor.canRestore():
		err = errTruncatedPrimary
	default:
		migration = predecessor.Copy.Slot == 0 && predecessor.Primary != "" &&
			owner.verifiedMigration(predecessor.Primary)
		store, err = openSQLiteFile(absolute, file, identity, p, source, create, evidence.installation, !predecessor.Enrolled)
	}
	restored := !create && (databaseDamage(err) || predecessor.Fence.Member != "")
	if restored {
		store, err = evidence.restorePrimary(absolute, predecessor, p, source)
	}
	if err != nil {
		err = errors.Join(ErrStorage, err, evidence.fault(string(safetyStorageFailure)))
		_ = owner.close()
		return nil, err
	}
	s := &Service{store: store, owner: owner, evidence: evidence, reopen: make(chan struct{})}
	if err := s.verifyOwnership(); err != nil {
		err = errors.Join(ErrStorage, err, evidence.fault(string(safetyStorageFailure)))
		_ = s.close()
		return nil, err
	}
	if restored || migration {
		if restored {
			err = s.completeRestore()
		} else {
			evidence.primary, err = s.primaryReceipt()
		}
		if err != nil {
			err = errors.Join(ErrStorage, err, evidence.fault(string(safetyStorageFailure)))
			_ = s.close()
			return nil, err
		}
	}
	if err := evidence.settle(false); err != nil {
		_ = s.close()
		return nil, errors.Join(ErrStorage, err)
	}
	store.sqlite.onClockFault = func(reason faultReason) error {
		s.state.Store(uint32(ServiceLocked))
		return evidence.fault("clock:" + string(reason))
	}
	return s, nil
}

func (s *Service) State() ServiceState {
	return ServiceState(s.state.Load())
}

// StorageReopen closes when a scoped storage recovery needs a new service
// handle. The old handle remains locked and must release exclusive ownership.
func (s *Service) StorageReopen() <-chan struct{} {
	return s.reopen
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
	return s.startWithRecovery(context.Background(), nil)
}

func (s *Service) startWithRecovery(ctx context.Context, verifier InterruptionVerifier) error {
	return s.startRecoveryAttempt(ctx, verifier, nil)
}

func (s *Service) startRecoveryAttempt(ctx context.Context, verifier InterruptionVerifier, boot *bootRecovery) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.shuttingDown || s.State() != ServiceLocked {
		return ErrServiceLocked
	}
	err := s.protect("startup", func() error { return s.startLocked(ctx, verifier, boot) })
	if err == nil {
		return s.ready()
	}
	return err
}

func (s *Service) startLocked(ctx context.Context, verifier InterruptionVerifier, boot *bootRecovery) error {
	marker, err := s.safetyMarker()
	if err != nil {
		return err
	}
	if boot != nil && marker.boot != "" {
		current, err := boot.sync.BootID()
		switch {
		case err != nil && s.evidence.current.BlockedBy.Sequence != 0:
			// Existing ambiguity already bars automatic recovery. An
			// unavailable probe cannot turn trusted clearance into a wait.
			if err := s.recordFault(safetyUnsafeRestart); err != nil {
				return err
			}
			return ErrServiceLocked
		case errors.Is(err, clock.ErrInvalidBootID) || err == nil && !clock.ValidBootID(current):
			return errors.Join(ErrClockObservation, s.evidence.fault("clock:"+string(faultBoot)))
		case err != nil:
			return errBootTimePending
		}
		if boot.target != "" && boot.target != current {
			return errors.Join(ErrClockObservation, s.evidence.fault("clock:"+string(faultBoot)))
		}
		if current != marker.boot {
			boot.target = current
			recovered, err := s.recoverInterruption(ctx, marker, verifier, boot)
			if recovered || err != nil {
				return err
			}
			// Boot change alone is not a clock fault. The old authority
			// could not be established with this evidence or verifier.
			if err := s.recordFault(safetyUnsafeRestart); err != nil {
				return err
			}
			return ErrServiceLocked
		}
	}
	if marker.state == safetyClean && !s.evidence.restored {
		if s.evidence.current.BlockedBy.Sequence != 0 || s.evidence.checkpoint == (evidenceCheckpoint{}) {
			// An interrupted operation or a legacy CLEAN database still
			// needs explicit clearance. Do not sample the clock here.
			if err := s.recordFault(safetyStorageFailure); err != nil {
				return err
			}
			return ErrServiceLocked
		}
		if s.evidence.checkpoint != checkpointOf(marker) {
			return fmt.Errorf("%w: clean marker does not match the security evidence: %w", ErrStorage, errSafetyState)
		}
		receipt, err := s.primaryReceipt()
		if err != nil {
			return err
		}
		// Consume CLEAN before a clock fault can be detected. A failed
		// clock-fault commit during startup must not leave reusable CLEAN.
		pending, err := s.reserveStartup(marker)
		if err != nil {
			return err
		}
		if s.evidence.current.Copy.Slot != 0 && receipt != s.evidence.current.Primary {
			return fmt.Errorf("%w: clean SQLite does not match protected history: %w", ErrStorage, errSecurityEvidence)
		}
		return s.activate(pending, safetyStarted, marker.boot, nil)
	}
	if marker.state == safetyRunning || s.evidence.restored && marker.state == safetyClean {
		recovered, err := s.recoverInterruption(ctx, marker, verifier, nil)
		if recovered || err != nil {
			return err
		}
	}
	faultEvent := safetyUnsafeRestart
	if marker.state != safetyRunning && !s.evidence.restored {
		faultEvent = ""
		var active bool
		err := s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
			var err error
			active, err = hasActiveSessions(tx)
			return nil, err
		})
		if err != nil {
			return err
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
		return err
	}
	if faultEvent == safetyUnverified {
		return errors.Join(ErrStorage, errSafetyState)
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
	err := s.protect("recover", func() error { return s.recoverLocked(actor, requested) })
	if err == nil {
		return s.ready()
	}
	return err
}

func (s *Service) recoverLocked(actor *uint32, requested safetyEvent) error {
	marker, err := s.safetyMarker()
	if err != nil {
		return err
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
			return err
		}
	}
	return s.activate(marker, event, "", actor)
}

func (s *Service) activate(marker safetyMarker, event safetyEvent, boot string, actor *uint32) error {
	return s.activateClock(marker, event, boot, actor, nil)
}

func (s *Service) activateClock(marker safetyMarker, event safetyEvent, boot string, actor *uint32, bootCheck bootClockCheck) error {
	running, err := s.clockTransition(marker, event, boot, actor, bootCheck)
	if err != nil {
		return err
	}
	s.store.sqlite.running = running
	s.evidence.checkpoint = checkpointOf(running)
	s.evidence.authorityEpoch = s.evidence.epoch
	s.evidence.restored = false
	return nil
}

func (s *Service) ready() error {
	record := s.evidence.current
	if record.State != evidenceSettled || record.BlockedBy.Sequence != 0 || record.Quiescing ||
		record.Primary == "" || record.AuthorityEpoch != s.evidence.epoch || record.Copy.Slot == 0 ||
		record.Restored || record.Fence.Member != "" || record.Copy.Primary != record.Primary ||
		record.Checkpoint != checkpointOf(s.store.sqlite.running) {
		return errors.Join(ErrServiceLocked, ErrStorage, errSecurityEvidence)
	}
	s.generation = lease.NewToken()
	s.state.Store(uint32(ServiceReady))
	return nil
}

func (s *Service) clockTransition(marker safetyMarker, event safetyEvent, boot string, actor *uint32,
	bootCheck bootClockCheck,
) (safetyMarker, error) {
	var next safetyMarker
	// Automatic recovery has a boot constraint. Only the independent
	// cross-boot check may replace a healthy baseline during that recovery.
	recoverClock := event == safetyInitialized || event == safetyRecovered && boot == ""
	interruption := event == safetyRecovered && boot != ""
	err := s.store.sqlite.withClockTransition(recoverClock, bootCheck, func(tx *sql.Tx) error {
		current, err := loadSafety(tx)
		if err != nil {
			return err
		}
		if current != marker {
			return errSafetyState
		}
		if interruption {
			primary, err := s.primaryReceipt()
			if err != nil {
				return err
			}
			if primary != s.evidence.primary {
				return fmt.Errorf("%w: SQLite changed during interruption verification", errSecurityEvidence)
			}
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
		if interruption {
			if err := forfeitServiceSessions(tx); err != nil {
				return nil, err
			}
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
	evidenceErr := s.evidence.fault(string(event))
	return errors.Join(ErrServiceLocked, cause, evidenceErr, s.recordFault(event))
}

func (s *Service) protect(operation string, work func() error) error {
	_, err := protectOperation(s, operation, func() (struct{}, error) {
		return struct{}{}, work()
	})
	return err
}

// protectOperation runs under the operation mutex or before a new handle is
// exposed. Even a policy denial can commit expiry. Both positive decisions
// and ordinary denials require a durable outcome after the primary commit.
func protectOperation[T any](s *Service, operation string, work func() (T, error)) (T, error) {
	var zero T
	predecessor := s.evidence.current
	if predecessor.Fence.Member != "" {
		return zero, ErrServiceLocked
	}
	if err := s.evidence.begin(operation); err != nil {
		s.state.Store(uint32(ServiceLocked))
		return zero, errors.Join(ErrServiceLocked, ErrStorage, err)
	}
	if err := s.verifyOwnership(); err != nil {
		return zero, s.lockAfterFailure(err, safetyStorageFailure)
	}
	if s.State() == ServiceReady || s.State() == ServiceDraining {
		primary, err := s.primaryReceipt()
		if err != nil || primary != predecessor.Primary {
			return zero, s.lockAfterFailure(errors.Join(ErrStorage, errSecurityEvidence, err), safetyStorageFailure)
		}
		s.store.sqlite.trackRedemption = operation == "authorize" && predecessor.canRestore() &&
			predecessor.Checkpoint == checkpointOf(s.store.sqlite.running)
	}
	result, err := work()
	s.store.sqlite.trackRedemption = false
	var uncertain *redemptionCommitFailure
	if errors.As(err, &uncertain) {
		s.state.Store(uint32(ServiceLocked))
		if ownershipErr := s.verifyOwnership(); ownershipErr != nil {
			return zero, s.lockAfterFailure(errors.Join(err, ownershipErr), safetyStorageFailure)
		}
		s.evidence.fence, s.evidence.fenceClock = uncertain.fence, uncertain.tail
		if settleErr := s.evidence.settle(false); settleErr != nil {
			return zero, s.lockAfterFailure(errors.Join(err, settleErr), safetyStorageFailure)
		}
		close(s.reopen)
		return zero, errors.Join(ErrServiceLocked, err)
	}
	switch {
	case errors.Is(err, ErrClockFault), errors.Is(err, ErrClockUninitialized), errors.Is(err, ErrClockObservation):
		return zero, s.lockAfterFailure(err, safetyClockFault)
	case errors.Is(err, ErrStorage), errors.Is(err, ErrServiceOwnership):
		return zero, s.lockAfterFailure(err, safetyStorageFailure)
	case errors.Is(err, ErrQuiescence):
		return zero, s.lockAfterFailure(err, safetyQuiescenceFailed)
	case err == nil, err == ErrServiceLocked, err == errBootTimePending, errors.Is(err, ErrDenied), errors.Is(err, ErrInvalidInput),
		errors.Is(err, ErrAdapterDenied), errors.Is(err, ErrResourceConflict), errors.Is(err, policy.ErrCutoffReached):
		// These outcomes carry no additional fault.
	default:
		return zero, s.lockAfterFailure(err, safetyStorageFailure)
	}
	if err := s.verifyOwnership(); err != nil {
		return zero, s.lockAfterFailure(err, safetyStorageFailure)
	}
	primary, receiptErr := s.primaryReceipt()
	if receiptErr != nil {
		return zero, s.lockAfterFailure(receiptErr, safetyStorageFailure)
	}
	if err == errBootTimePending {
		// Waiting is safe to repeat only when it leaves the authoritative
		// primary version unchanged. Never turn a stale receipt into proof.
		if s.evidence.primary != "" && primary != s.evidence.primary {
			return zero, s.lockAfterFailure(errors.Join(ErrStorage, errSecurityEvidence), safetyStorageFailure)
		}
	} else {
		if s.State() == ServiceReady || s.State() == ServiceDraining ||
			(operation == "startup" || operation == "recover") && err == nil {
			if err := s.checkpointRecovery(primary); err != nil {
				return zero, s.lockAfterFailure(err, safetyStorageFailure)
			}
		}
		// A locked operation can commit an audit or safety transition. Its
		// newer receipt makes a retained older recovery copy ineligible.
		s.evidence.primary = primary
	}
	if err := s.evidence.settle(operation == "recover" && err == nil); err != nil {
		// The operation may already have committed. Never release its
		// result or retry it as a fresh operation.
		return zero, s.lockAfterFailure(errors.Join(ErrStorage, err), safetyStorageFailure)
	}
	return result, err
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
	return protectOperation(s, "authorize", func() (T, error) { return work(s.store) })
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
	return protectOperation(s, "inspect", func() (Status, error) { return s.store.Inspect(id, member, resource) })
}

func (s *Service) ClockStatus() (ClockStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ClockStatus{}, ErrServiceLocked
	}
	return protectOperation(s, "clock_status", func() (ClockStatus, error) {
		status, err := s.store.ClockStatus()
		if err == nil && s.State() != ServiceLocked && (status.Locked || !status.Initialized) {
			err = ErrClockFault
		}
		return status, err
	})
}

// Terminate can remove access while draining. When locked it can only confirm
// a terminal state. Its result never carries authorization.
func (s *Service) Terminate(id GrantID, member, resource string) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Status{}, ErrServiceLocked
	}
	return protectOperation(s, "terminate", func() (Status, error) {
		if s.State() == ServiceLocked {
			status, err := s.store.Inspect(id, member, resource)
			if err == nil && status.Session != SessionExpired && status.Session != SessionForfeited {
				return Status{}, ErrServiceLocked
			}
			return status, err
		}
		return s.store.access(id, member, resource, false, terminate)
	})
}

// Shutdown drains authorization, verifies quiescence and durable state, and
// commits CLEAN before releasing ownership. On failure it stays locked.
func (s *Service) Shutdown(ctx context.Context, quiescer AuthorizationQuiescer) error {
	s.mu.Lock()
	if s.State() != ServiceReady {
		s.mu.Unlock()
		return ErrServiceLocked
	}
	if err := s.protect("drain", func() error {
		s.evidence.quiescing = true
		return nil
	}); err != nil {
		s.mu.Unlock()
		return err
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
	if err := s.protect("shutdown", func() error {
		if err != nil {
			return errors.Join(ErrQuiescence, err)
		}
		marker := s.store.sqlite.running
		clean, err := s.clockTransition(marker, safetyShutdown, marker.boot, nil, nil)
		if err == nil {
			s.evidence.checkpoint = checkpointOf(clean)
			s.evidence.quiescing = false
		}
		return err
	}); err != nil {
		return err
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
