package lifecycle

import (
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/mattn/go-sqlite3"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

var errTruncatedPrimary = errors.New("truncated SQLite primary")

func databaseDamage(err error) bool {
	var sqliteErr sqlite3.Error
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, errTruncatedPrimary) ||
		errors.As(err, &sqliteErr) && (sqliteErr.Code == sqlite3.ErrCorrupt || sqliteErr.Code == sqlite3.ErrNotADB)
}

func (r evidenceRecord) canRestore() bool {
	return r.State == evidenceSettled && r.BlockedBy.Sequence == 0 && !r.Quiescing &&
		r.Checkpoint.Event > 0 && r.AuthorityEpoch != "" && r.Copy.Slot != 0 &&
		r.Primary == r.Copy.Primary && r.Copy.Revision.Safety == r.Checkpoint.Event
}

func (e *securityEvidence) validateRecoveryImage(path string, copy recoveryCopy, p policy.Policy) error {
	db, err := sql.Open("sqlite3", immutableSQLiteURI(path))
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != lifecycleSchemaVersion {
		return errors.Join(errors.New("incompatible recovery image schema"), err)
	}
	if err := verifySQLiteSettings(tx); err != nil {
		return err
	}
	if err := verifyLifecycleSchema(tx, lifecycleSchema); err != nil {
		return err
	}
	store := sqliteStore{serviceOwned: true, identity: e.policy, evidenceID: e.installation}
	if err := store.verifyPolicy(tx); err != nil {
		return err
	}
	if err := verifySQLiteIntegrity(tx); err != nil {
		return err
	}
	if err := verifyRegistry(tx); err != nil {
		return err
	}
	if err := verifyServiceGrants(tx, p, nil); err != nil {
		return err
	}
	marker, err := loadSafety(tx)
	if err != nil || checkpointOf(marker) != e.checkpoint {
		return errors.Join(errSafetyState, err)
	}
	rev, err := readRecoveryRevision(tx)
	if err != nil || rev != copy.Revision {
		return errors.Join(errors.New("recovery image revision differs"), err)
	}
	state, _, err := loadClockState(tx)
	if err != nil || !state.healthy() || state.baseline.BootID != marker.boot {
		return errors.Join(errClockState, err)
	}
	var invalidFence bool
	err = tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM consumption_fences f JOIN grants g
		USING (member, reward_day) WHERE g.grant_state = 'redeemed')`).Scan(&invalidFence)
	if err != nil || invalidFence {
		return errors.Join(errors.New("inconsistent recovery consumption fence"), err)
	}
	return nil
}

// restorePrimary runs only under an armed open operation, with the protected
// directory exclusively held. It restores precisely the image named by the
// settled predecessor. The previous backup file is never renamed or consumed.
func (e *securityEvidence) restorePrimary(path string, predecessor evidenceRecord, p policy.Policy,
	source clock.Source,
) (*DurableStore, error) {
	if !predecessor.canRestore() {
		return nil, fmt.Errorf("%w: no authoritative recovery copy", errSecurityEvidence)
	}
	stage := e.base + ".restore-next"
	if err := e.newRecoveryFile(stage); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(e.recoveryPath(stage), os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	digest, copyErr := e.digestRecoveryFile(recoverySlot(e.base, predecessor.Copy.Slot), f, false)
	if err := errors.Join(copyErr, f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	if digest != predecessor.Copy.Digest {
		return nil, errors.New("recovery copy digest does not match protected evidence")
	}
	if err := e.validateRecoveryImage(e.recoveryPath(stage), predecessor.Copy, p); err != nil {
		return nil, err
	}

	if e.owner.database != nil {
		if err := e.owner.database.Close(); err != nil {
			return nil, err
		}
		e.owner.database = nil
	}
	if err := e.quarantinePrimary(); err != nil {
		return nil, err
	}
	if err := e.move(stage, e.base); err != nil {
		return nil, err
	}
	info, err := e.owner.lockDatabase(path, false)
	if err != nil {
		return nil, err
	}
	store, err := openSQLiteFile(path, info, e.policy, p, source, false, e.installation, false)
	if err != nil {
		return nil, err
	}
	err = store.sqlite.transact(func(tx *sql.Tx) (error, error) {
		return nil, reconcileRecoveryImage(tx, predecessor, p)
	})
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	return store, nil
}

func (s *Service) completeRestore() error {
	receipt, err := s.primaryReceipt()
	if err != nil {
		return err
	}
	s.evidence.primary = receipt
	s.evidence.restored = true
	s.evidence.fence, s.evidence.fenceClock = consumptionFence{}, recoveryClock{}
	return s.checkpointRecovery(receipt)
}

func (e *securityEvidence) quarantinePrimary() error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(e.recoveryPath(e.base + suffix)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("unexpected SQLite WAL sidecar during recovery"), err)
		}
	}
	// Retain one damaged image and its journal for offline inspection.
	// Later failures never overwrite the retained artifacts.
	for _, suffix := range []string{"", "-journal"} {
		old, archive := e.base+suffix, e.base+".recovery-damaged"+suffix
		if _, err := serviceDatabaseFile(e.recoveryPath(old)); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if _, err := serviceDatabaseFile(e.recoveryPath(archive)); errors.Is(err, os.ErrNotExist) {
			if err := e.renameRecoveryFile(old, archive); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if suffix != "" {
			// The old journal must never be replayed against the replacement.
			if err := os.Remove(e.recoveryPath(old)); err != nil {
				return err
			}
		}
	}
	return e.owner.directory.Sync()
}

func reconcileRecoveryImage(tx *sql.Tx, r evidenceRecord, p policy.Policy) error {
	if err := restoreRecoveryClock(tx, r.Copy.Clock); err != nil {
		return err
	}
	entry, err := tx.Exec("INSERT INTO storage_recovery_events (copy_generation,safety_event_id) VALUES (?,?)",
		r.Copy.Generation, r.Checkpoint.Event)
	if err != nil {
		return err
	}
	fence := r.Fence
	if fence.Member == "" {
		return nil
	}
	_, high, err := r.FenceClock.observation(r.Checkpoint.Boot)
	if err != nil {
		return err
	}
	day, err := p.CalendarDay(high)
	if err != nil || rewardDay(memberDay{day: day}) != fence.Day {
		return errors.Join(errors.New("uncertain redemption does not match protected policy date"), err)
	}
	if err := restoreRecoveryClock(tx, r.FenceClock); err != nil {
		return err
	}
	var resource string
	var state GrantState
	err = tx.QueryRow("SELECT resource,grant_state FROM grants WHERE member=? AND reward_day=?", fence.Member, fence.Day).
		Scan(&resource, &state)
	if err != nil || resource != fence.Resource || state != GrantIssued {
		return errors.Join(errors.New("uncertain redemption does not match original eligibility"), err)
	}
	event, err := entry.LastInsertId()
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO consumption_fences (member,reward_day,recovery_event_id) VALUES (?,?,?)", fence.Member, fence.Day, event)
	return err
}
