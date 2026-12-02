package lifecycle

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/mattn/go-sqlite3"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

// SQLite already waits for transient locks via its busy timeout. Retry only
// acquiring a transaction, before executing any protected statement.
func retrySQLite[T any](begin func() (T, error)) (T, error) {
	for attempt := 0; ; attempt++ {
		value, err := begin()
		var sqliteErr sqlite3.Error
		if attempt == 2 || !errors.As(err, &sqliteErr) ||
			(sqliteErr.Code != sqlite3.ErrBusy && sqliteErr.Code != sqlite3.ErrLocked &&
				sqliteErr.ExtendedCode != sqlite3.ErrIoErrLock) {
			return value, err
		}
		time.Sleep(time.Duration(attempt+1) * 50 * time.Millisecond)
	}
}

type recoveryRevision struct {
	Grants, Admin, Safety, Clock, Storage int64
}

// Every authoritative non-clock-sample edit appends to one of these tables.
// The image digest, not this change detector, authenticates a recovery copy.
func readRecoveryRevision(tx *sql.Tx) (recoveryRevision, error) {
	var r recoveryRevision
	err := tx.QueryRow(`SELECT
		COALESCE((SELECT max(rowid) FROM lifecycle_events), 0),
		COALESCE((SELECT max(id) FROM admin_events), 0),
		COALESCE((SELECT max(id) FROM service_events), 0),
		COALESCE((SELECT max(id) FROM clock_events), 0),
		COALESCE((SELECT max(id) FROM storage_recovery_events), 0)`).
		Scan(&r.Grants, &r.Admin, &r.Safety, &r.Clock, &r.Storage)
	return r, err
}

type recoveryClock struct {
	Last, High    string
	Before, After time.Duration
}

func readRecoveryClock(tx *sql.Tx) (recoveryClock, error) {
	state, _, err := loadClockState(tx)
	if err != nil {
		return recoveryClock{}, err
	}
	if !state.healthy() {
		return recoveryClock{}, ErrClockFault
	}
	return recoveryClock{
		Last: state.last.Wall.Format(time.RFC3339Nano), High: state.wallHigh.Format(time.RFC3339Nano),
		Before: state.last.BootBefore, After: state.last.BootAfter,
	}, nil
}

func (r recoveryClock) observation(boot string) (clock.Observation, time.Time, error) {
	wall, err := time.Parse(time.RFC3339Nano, r.Last)
	if err != nil {
		return clock.Observation{}, time.Time{}, err
	}
	high, err := time.Parse(time.RFC3339Nano, r.High)
	if err != nil {
		return clock.Observation{}, time.Time{}, err
	}
	sample := clock.Observation{BootID: boot, Wall: wall.UTC(), BootBefore: r.Before, BootAfter: r.After}
	if sample.Validate() != nil || !clock.ValidWall(high) || high.Before(wall) || high.After(wall.Add(2*clockTolerance)) {
		return clock.Observation{}, time.Time{}, errClockState
	}
	return sample, high.UTC(), nil
}

func restoreRecoveryClock(tx *sql.Tx, r recoveryClock) error {
	state, _, err := loadClockState(tx)
	if err != nil {
		return err
	}
	if !state.healthy() {
		return ErrClockFault
	}
	sample, high, err := r.observation(state.baseline.BootID)
	if err != nil || (sample != state.last && !orderedObservations(state.last, sample)) ||
		!withinClockTolerance(state.baseline, sample) || high.Before(state.wallHigh) ||
		sample == state.last && !high.Equal(state.wallHigh) {
		return errClockState
	}
	if err := updateClockHighWater(tx, state.last, sample, high); err != nil {
		return err
	}
	_, _, err = loadClockState(tx)
	return err
}

type consumptionFence struct {
	Member, Day, Resource string
}

func (f consumptionFence) valid() bool {
	var year, month, day int
	if _, err := fmt.Sscanf(f.Day, "%d-%d-%d", &year, &month, &day); err != nil {
		return false
	}
	at := time.Date(year, time.Month(month), day, 12, 0, 0, 0, time.UTC)
	key := memberDay{day: policy.Date{Year: year, Month: time.Month(month), Day: day}}
	return clock.ValidWall(at) && at.Year() == year && int(at.Month()) == month && at.Day() == day &&
		rewardDay(key) == f.Day && validIdentities(f.Member, f.Resource)
}

func rewardFenced(tx *sql.Tx, key memberDay) (bool, error) {
	var fenced bool
	err := tx.QueryRow("SELECT EXISTS (SELECT 1 FROM consumption_fences WHERE member=? AND reward_day=?)",
		key.member, rewardDay(key)).Scan(&fenced)
	return fenced, err
}

// This error can be produced only after all guarded statements for a first
// redemption have completed successfully and the *commit* returns SQLite I/O
// uncertainty. No result has been released and no later check has run. Other
// failures retain the normal unresolved-operation/fault disposition.
type redemptionCommitFailure struct {
	fence consumptionFence
	tail  recoveryClock
	err   error
}

func (e *redemptionCommitFailure) Error() string {
	return fmt.Sprintf("uncertain SQLite redemption commit: %v", e.err)
}
