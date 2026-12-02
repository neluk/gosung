package lifecycle

import (
	"database/sql"
	"errors"
	"os"
	"sync"
	"time"

	"gosung/internal/clock"
)

var (
	ErrClockUninitialized = errors.New("clock baseline requires trusted initialization")
	ErrClockFault         = errors.New("clock fault lockdown")
	ErrClockObservation   = errors.New("invalid recovery clock observation")
	ErrClockHealthy       = errors.New("trusted clock baseline is already active")
)

const clockTolerance = 2 * time.Second

type faultReason string

const (
	faultSource faultReason = "source_failure"
	faultSample faultReason = "invalid_sample"
	faultOrder  faultReason = "observation_order"
	faultBoot   faultReason = "boot_changed"
	faultDrift  faultReason = "wall_deviation"
	faultState  faultReason = "invalid_clock_state"
	faultTiming faultReason = "invalid_session_timing"
)

var errClockState = errors.New("inconsistent stored clock state")

type clockState struct {
	kind     string
	baseline clock.Observation
	last     clock.Observation
	wallHigh time.Time
}

func (s clockState) healthy() bool {
	return s.kind == "initialized" || s.kind == "recovered"
}

type clockFault struct {
	reason faultReason
	sample *clock.Observation
}

// An uncommitted fault is latched across handles on the same physical file.
// Keep pending entries on final close so reopening in this process cannot
// forget a fault just because the database was temporarily unwritable.
type clockGuard struct {
	mu      sync.Mutex
	file    os.FileInfo
	users   int
	pending *clockFault
}

var clockGuards struct {
	sync.Mutex
	entries []*clockGuard
}

func acquireClockGuard(file os.FileInfo) *clockGuard {
	clockGuards.Lock()
	defer clockGuards.Unlock()
	for _, entry := range clockGuards.entries {
		if os.SameFile(file, entry.file) {
			entry.users++
			return entry
		}
	}
	entry := &clockGuard{file: file, users: 1}
	clockGuards.entries = append(clockGuards.entries, entry)
	return entry
}

func releaseClockGuard(entry *clockGuard) {
	entry.mu.Lock()
	defer entry.mu.Unlock()
	clockGuards.Lock()
	defer clockGuards.Unlock()
	entry.users--
	if entry.users != 0 || entry.pending != nil {
		return
	}
	for i, candidate := range clockGuards.entries {
		if candidate == entry {
			last := len(clockGuards.entries) - 1
			clockGuards.entries[i] = clockGuards.entries[last]
			clockGuards.entries[last] = nil
			clockGuards.entries = clockGuards.entries[:last]
			return
		}
	}
}

// ClockStatus reports the persisted clock authorization state. Pending
// indicates that a fault was detected but could not yet be committed.
type ClockStatus struct {
	Initialized bool   `json:"initialized"`
	Locked      bool   `json:"locked"`
	Pending     bool   `json:"pending"`
	FaultReason string `json:"fault_reason,omitempty"`
}

func (s *DurableStore) ClockStatus() (ClockStatus, error) {
	if !s.ready() {
		return ClockStatus{}, ErrDenied
	}
	storage := s.sqlite
	if status, pending := storage.guard.pendingStatus(); pending {
		return status, nil
	}
	var status ClockStatus
	err := storage.transact(func(tx *sql.Tx) (error, error) {
		if pendingStatus, pending := storage.guard.pendingStatus(); pending {
			status = pendingStatus
			return nil, nil
		}
		state, reason, err := loadClockState(tx)
		if err != nil {
			return nil, err
		}
		status = ClockStatus{Initialized: state.healthy(), Locked: state.kind == "fault", FaultReason: string(reason)}
		return nil, nil
	})
	if err != nil {
		return ClockStatus{}, err
	}
	return status, nil
}

func (g *clockGuard) pendingStatus() (ClockStatus, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending == nil {
		return ClockStatus{}, false
	}
	return ClockStatus{Locked: true, Pending: true, FaultReason: string(g.pending.reason)}, true
}

// CheckClock validates current continuity without authorizing any reward.
func (s *DurableStore) CheckClock() error {
	if !s.ready() {
		return ErrDenied
	}
	return s.sqlite.withClock(false, nil)
}

// RecoverClock is reserved for trusted internal administration. A healthy
// baseline cannot be replaced. If this call discovers a new fault, the fault
// is committed first and a subsequent explicit recovery is required.
func (s *DurableStore) RecoverClock() error {
	if !s.ready() {
		return ErrDenied
	}
	return s.sqlite.withClock(true, nil)
}

type clockWork func(*sql.Tx, clockView) (decision, failure error)
type bootClockCheck func(clockState, clock.Observation) (faultReason, error)

func (s *sqliteStore) withClock(recoverClock bool, work clockWork) error {
	return s.withClockPrepared(recoverClock, nil, work)
}

// prepare runs inside the immediate transaction before either clock validation
// or a trusted baseline transition. Work shares that transaction and sample.
func (s *sqliteStore) withClockPrepared(recoverClock bool, prepare func(*sql.Tx) error, work clockWork) error {
	return s.withClockTransition(recoverClock, nil, prepare, work)
}

func (s *sqliteStore) withClockTransition(recoverClock bool, bootCheck bootClockCheck, prepare func(*sql.Tx) error, work clockWork) error {
	guardHeld := false
	defer func() {
		if guardHeld {
			s.guard.mu.Unlock()
		}
	}()
	faultCommitted := false
	var evidenceErr error
	err := s.transact(func(tx *sql.Tx) (error, error) {
		if prepare != nil {
			if err := prepare(tx); err != nil {
				return nil, err
			}
		}
		// SQLite serializes writers before sampling. Hold the process latch
		// through commit so the next transaction observes any uncommitted fault.
		s.guard.mu.Lock()
		guardHeld = true
		state, _, err := loadClockState(tx)
		if err != nil && !errors.Is(err, errClockState) {
			return nil, err
		}
		if errors.Is(err, errClockState) && s.guard.pending == nil {
			s.guard.pending = &clockFault{reason: faultState}
		}
		lockDown := func() (error, error) {
			if s.onClockFault != nil {
				evidenceErr = s.onClockFault(s.guard.pending.reason)
			}
			active := false
			if state.kind == "fault" {
				var err error
				active, err = hasActiveSessions(tx)
				if err != nil {
					return nil, err
				}
			}
			if state.kind != "fault" || active {
				if err := persistFault(tx, *s.guard.pending, state.last); err != nil {
					return nil, err
				}
			}
			faultCommitted = true
			return ErrClockFault, nil
		}
		if s.guard.pending != nil {
			return lockDown()
		}
		if !state.healthy() && !recoverClock {
			if state.kind == "fault" {
				return ErrClockFault, nil
			}
			return ErrClockUninitialized, nil
		}

		sample, sampleErr := s.clock.Observe()
		sample.Wall = sample.Wall.UTC()
		if bootCheck != nil {
			var reason faultReason
			var decision error
			switch {
			case sampleErr != nil:
				reason = faultSource
			case sample.Validate() != nil:
				reason = faultSample
			default:
				reason, decision = bootCheck(state, sample)
			}
			if reason != "" {
				fault := &clockFault{reason: reason}
				if sample.Validate() == nil {
					fault.sample = &sample
				}
				s.guard.pending = fault
				return lockDown()
			}
			if decision != nil || work == nil {
				return decision, nil
			}
			// Keep the prior trusted high water across a tolerated rollback.
			// The new elapsed origin, reward reconciliation and marker all
			// commit in the same transaction.
			wallHigh := sample.Wall
			if state.wallHigh.After(wallHigh) {
				wallHigh = state.wallHigh
			}
			decision, failure := work(tx, clockView{Observation: sample, baseline: sample, wallHigh: wallHigh})
			if failure != nil {
				return nil, failure
			}
			if decision != nil {
				// A new epoch cannot commit without successful reconciliation.
				return nil, decision
			}
			if err := saveClockTransition(tx, "recovered", "", &sample, sample); err != nil {
				return nil, err
			}
			if wallHigh.After(sample.Wall) {
				return nil, updateClockHighWater(tx, clock.Observation{}, sample, wallHigh)
			}
			return nil, nil
		}
		if !state.healthy() {
			if sampleErr != nil || sample.Validate() != nil ||
				(state.last.BootID == sample.BootID && !orderedObservations(state.last, sample)) {
				return ErrClockObservation, nil
			}
			active, err := hasActiveSessions(tx)
			if err != nil {
				return nil, err
			}
			if active {
				s.guard.pending = &clockFault{reason: faultState}
				return lockDown()
			}
			kind := "initialized"
			if state.kind == "fault" {
				kind = "recovered"
			}
			if err := saveClockTransition(tx, kind, "", &sample, sample); err != nil {
				return nil, err
			}
			if work != nil {
				return work(tx, clockView{Observation: sample, baseline: sample, wallHigh: sample.Wall})
			}
			return nil, nil
		}

		fault := detectClockFault(state, sample, sampleErr)
		if fault != nil {
			s.guard.pending = fault
			return lockDown()
		}
		wallHigh := state.wallHigh
		if sample.Wall.After(wallHigh) {
			wallHigh = sample.Wall
		}
		if recoverClock && work == nil {
			return ErrClockHealthy, updateClockHighWater(tx, state.last, sample, wallHigh)
		}
		var decision error
		if work != nil {
			var failure error
			decision, failure = work(tx, clockView{Observation: sample, baseline: state.baseline, wallHigh: wallHigh})
			if failure != nil {
				return nil, failure
			}
			if errors.Is(decision, errInvalidTiming) {
				s.guard.pending = &clockFault{reason: faultTiming, sample: &sample}
				return lockDown()
			}
		}
		return decision, updateClockHighWater(tx, state.last, sample, wallHigh)
	})
	if faultCommitted && err == ErrClockFault {
		s.guard.pending = nil
	}
	if evidenceErr != nil {
		return errors.Join(err, evidenceErr)
	}
	return err
}

func detectClockFault(state clockState, sample clock.Observation, err error) *clockFault {
	if err != nil {
		return &clockFault{reason: faultSource}
	}
	if sample.Validate() != nil {
		return &clockFault{reason: faultSample}
	}
	if sample.BootID != state.baseline.BootID {
		return &clockFault{reason: faultBoot, sample: &sample}
	}
	if !orderedObservations(state.last, sample) {
		return &clockFault{reason: faultOrder, sample: &sample}
	}
	if !withinClockTolerance(state.baseline, sample) {
		return &clockFault{reason: faultDrift, sample: &sample}
	}
	return nil
}

func orderedObservations(last, sample clock.Observation) bool {
	if sample.BootBefore < last.BootAfter {
		return false
	}
	if sample.BootAfter == last.BootAfter && sample.BootAfter == sample.BootBefore &&
		last.BootBefore == last.BootAfter {
		return sample.Wall.Equal(last.Wall)
	}
	return true
}

func withinClockTolerance(baseline, sample clock.Observation) bool {
	if sample.Midpoint() < baseline.Midpoint() {
		return false
	}
	elapsed := sample.Midpoint() - baseline.Midpoint()
	expected := baseline.Wall.Add(elapsed)
	// Compare bounds directly to avoid time.Sub's duration saturation.
	return clock.ValidWall(expected) && !sample.Wall.Before(expected.Add(-clockTolerance)) &&
		!sample.Wall.After(expected.Add(clockTolerance))
}

func updateClockHighWater(tx *sql.Tx, last, sample clock.Observation, wallHigh time.Time) error {
	if sample == last {
		return nil
	}
	_, err := tx.Exec(`UPDATE clock_state SET last_wall = ?, last_boot_before = ?, last_boot_after = ?,
		wall_high = ? WHERE id = 1`, encodeTime(sample.Wall), sample.BootBefore, sample.BootAfter, encodeTime(wallHigh))
	return err
}

func hasActiveSessions(tx *sql.Tx) (bool, error) {
	var active bool
	err := tx.QueryRow("SELECT EXISTS (SELECT 1 FROM grants WHERE session_state = 'active')").Scan(&active)
	return active, err
}

func persistFault(tx *sql.Tx, fault clockFault, last clock.Observation) error {
	var at []byte
	if fault.sample != nil {
		at = encodeTime(fault.sample.Wall)
		if fault.sample.BootID != last.BootID || orderedObservations(last, *fault.sample) {
			last = *fault.sample
		}
	}
	if _, err := tx.Exec(`UPDATE grants SET session_state = 'forfeited', terminal_at = ?, clock_terminal = 'clock_fault'
		WHERE session_state = 'active'`, at); err != nil {
		return err
	}
	return saveClockTransition(tx, "fault", fault.reason, fault.sample, last)
}

func saveClockTransition(tx *sql.Tx, kind string, reason faultReason, sample *clock.Observation, last clock.Observation) error {
	var wall, bootID, before, after, reasonValue any
	if sample != nil {
		wall, bootID, before, after = encodeTime(sample.Wall), sample.BootID, sample.BootBefore, sample.BootAfter
	}
	if reason != "" {
		reasonValue = string(reason)
	}
	result, err := tx.Exec(`INSERT INTO clock_events (kind, reason, wall, boot_id, boot_before, boot_after)
		VALUES (?, ?, ?, ?, ?, ?)`, kind, reasonValue, wall, bootID, before, after)
	if err != nil {
		return err
	}
	eventID, err := result.LastInsertId()
	if err != nil {
		return err
	}
	var lastID any
	wall, before, after = nil, nil, nil
	if last.BootID != "" {
		wall, lastID, before, after = encodeTime(last.Wall), last.BootID, last.BootBefore, last.BootAfter
	}
	var wallHigh []byte
	if kind != "fault" {
		wallHigh = encodeTime(sample.Wall)
	}
	_, err = tx.Exec(`INSERT INTO clock_state (id, event_id, last_wall, last_boot_id, last_boot_before, last_boot_after, wall_high)
		VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET event_id = excluded.event_id, last_wall = excluded.last_wall,
			last_boot_id = excluded.last_boot_id, last_boot_before = excluded.last_boot_before,
			last_boot_after = excluded.last_boot_after, wall_high = excluded.wall_high`,
		eventID, wall, lastID, before, after, wallHigh)
	return err
}

type storedSample struct {
	wall          []byte
	before, after sql.NullInt64
}

func (s storedSample) decode(bootID string) (clock.Observation, error) {
	var sample clock.Observation
	if err := decodeTime(s.wall, &sample.Wall); err != nil {
		return clock.Observation{}, errClockState
	}
	if !s.before.Valid || !s.after.Valid {
		return clock.Observation{}, errClockState
	}
	sample.BootID, sample.BootBefore, sample.BootAfter = bootID, time.Duration(s.before.Int64), time.Duration(s.after.Int64)
	if sample.Validate() != nil {
		return clock.Observation{}, errClockState
	}
	return sample, nil
}

func (s storedSample) empty() bool {
	return s.wall == nil && !s.before.Valid && !s.after.Valid
}

func loadClockState(tx *sql.Tx) (clockState, faultReason, error) {
	var state clockState
	var event, latest sql.NullInt64
	var kind, reason, bootID, lastID sql.NullString
	var baseline, last storedSample
	var wallHigh []byte
	err := tx.QueryRow(`
		SELECT s.event_id, (SELECT max(id) FROM clock_events), e.kind, e.reason, e.boot_id,
			e.wall, e.boot_before, e.boot_after, s.last_wall, s.last_boot_id, s.last_boot_before, s.last_boot_after, s.wall_high
		FROM clock_state s LEFT JOIN clock_events e ON e.id = s.event_id WHERE s.id = 1`).Scan(
		&event, &latest, &kind, &reason, &bootID, &baseline.wall, &baseline.before, &baseline.after,
		&last.wall, &lastID, &last.before, &last.after, &wallHigh,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return state, "", errClockState
	}
	if err != nil {
		return state, "", err
	}
	if event != latest || event.Valid != kind.Valid || (event.Valid && event.Int64 <= 0) {
		return state, "", errClockState
	}
	state.kind = kind.String
	switch state.kind {
	case "initialized", "recovered":
		state.baseline, err = baseline.decode(bootID.String)
		if err != nil || reason.Valid {
			return clockState{}, "", errClockState
		}
		state.last, err = last.decode(lastID.String)
		if err != nil || lastID != bootID || (state.last != state.baseline && !orderedObservations(state.baseline, state.last)) ||
			!withinClockTolerance(state.baseline, state.last) {
			return clockState{}, "", errClockState
		}
		if decodeTime(wallHigh, &state.wallHigh) != nil || !clock.ValidWall(state.wallHigh) ||
			state.wallHigh.Before(state.baseline.Wall) || state.wallHigh.Before(state.last.Wall) ||
			state.wallHigh.After(state.last.Wall.Add(2*clockTolerance)) {
			return clockState{}, "", errClockState
		}
	case "fault":
		if !validFaultReason(faultReason(reason.String)) || wallHigh != nil {
			return clockState{}, "", errClockState
		}
		if !baseline.empty() || bootID.Valid {
			if _, err := baseline.decode(bootID.String); err != nil {
				return clockState{}, "", err
			}
		}
		if !last.empty() || lastID.Valid {
			state.last, err = last.decode(lastID.String)
			if err != nil {
				return clockState{}, "", errClockState
			}
		}
	case "", "migration":
		if !baseline.empty() || !last.empty() || reason.Valid || bootID.Valid || lastID.Valid || wallHigh != nil {
			return clockState{}, "", errClockState
		}
	default:
		return clockState{}, "", errClockState
	}
	return state, faultReason(reason.String), nil
}

func validFaultReason(reason faultReason) bool {
	switch reason {
	case faultSource, faultSample, faultOrder, faultBoot, faultDrift, faultState, faultTiming:
		return true
	default:
		return false
	}
}
