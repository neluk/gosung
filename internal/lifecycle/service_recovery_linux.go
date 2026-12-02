package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

// InterruptedService identifies the previously authorized service epoch. It
// is derived from protected state, never from a member or adapter request.
type InterruptedService struct {
	Installation string
	Epoch        string
	BootID       string
	SafetyEvent  int64
	// Resource is populated only if one enrollment covers all recorded
	// workload exposure. A verifier for one resource must require it.
	Resource Resource
}

// InterruptionVerifier is supplied by trusted hosting code with independent
// workload visibility. Success certifies that every previous publisher, gate,
// lease and workload for this installation is unusable and stays fenced
// through activation, and that independent enforcement left no unresolved
// security fault. The verifier must honor cancellation and must not call
// back into the recovering Service. A new IPC server, elapsed lease time, or
// absence of a controller process is insufficient proof.
type InterruptionVerifier interface {
	VerifyQuiescence(context.Context, InterruptedService) error
}

// OpenServiceWithRecovery enables a trusted implementation to establish
// quiescence for installations with potentially live workloads. Without an
// external verifier, the existing open APIs can only prove quiescence when
// protected state excludes prior resource enrollment and redemption.
func OpenServiceWithRecovery(ctx context.Context, path string, p policy.Policy, source clock.Source,
	verifier InterruptionVerifier,
) (*Service, error) {
	if ctx == nil {
		return nil, ErrInvalidInput
	}
	return openServiceWithRecovery(ctx, path, p, source, false, verifier)
}

// recoverInterruption runs with startup's intent armed and before publication.
// If the predecessor cannot qualify, the caller retains the legacy unsafe
// restart path. A checked failure during recovery propagates as a fault.
func (s *Service) recoverInterruption(ctx context.Context, marker safetyMarker, verifier InterruptionVerifier,
	boot *bootRecovery,
) (bool, error) {
	record := s.evidence.current
	if record.BlockedBy.Sequence != 0 || record.Quiescing || record.Primary == "" ||
		(record.AuthorityEpoch == "" && marker.state != safetyClean) ||
		record.Checkpoint != checkpointOf(marker) {
		return false, nil
	}

	previous := InterruptedService{
		Installation: record.Installation, Epoch: record.AuthorityEpoch, BootID: marker.boot, SafetyEvent: marker.event,
	}
	var mayHaveWorkload bool
	err := s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
		current, err := loadSafety(tx)
		if err != nil {
			return nil, err
		}
		if current != marker {
			return nil, errSafetyState
		}
		primary, err := s.primaryReceipt()
		if err != nil {
			return nil, err
		}
		if primary != record.Primary {
			return nil, fmt.Errorf("%w: interrupted epoch does not match the committed SQLite version", errSecurityEvidence)
		}
		if err := verifyRegistry(tx); err != nil {
			return nil, err
		}
		if err := verifyServiceGrants(tx, s.store.policy, nil); err != nil {
			return nil, err
		}
		if boot != nil {
			if _, pending := s.store.sqlite.guard.pendingStatus(); pending {
				return ErrClockFault, nil
			}
			oldClock, _, err := loadClockState(tx)
			if err != nil {
				return nil, err
			}
			if oldClock.kind == "fault" {
				return ErrClockFault, nil
			}
			if !oldClock.healthy() || oldClock.baseline.BootID != marker.boot {
				return ErrClockObservation, nil
			}
		}
		err = tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM resource_registry)
			OR EXISTS (SELECT 1 FROM admin_events WHERE kind = 'enrolled')
			OR EXISTS (SELECT 1 FROM grants WHERE grant_state = 'redeemed')
			OR EXISTS (SELECT 1 FROM lifecycle_events WHERE kind = 'redeemed')`).Scan(&mayHaveWorkload)
		if err != nil || !mayHaveWorkload || verifier == nil {
			return nil, err
		}
		previous.Resource, err = singleWorkloadResource(tx)
		return nil, err
	})
	if err != nil {
		return false, err
	}
	if mayHaveWorkload && (verifier == nil || record.AuthorityEpoch == "") {
		return false, nil
	}
	var bootCheck bootClockCheck
	if boot == nil {
		if err := s.store.CheckClock(); err != nil {
			return false, err
		}
	} else {
		if boot.reference == nil {
			return false, errBootTimePending
		}
		bootCheck = boot.check(s.store.policy, marker.boot)
		if err := s.store.sqlite.withClockTransition(false, bootCheck, nil, nil); err != nil {
			return false, err
		}
	}
	// The preliminary clock check may durably advance its high-water mark.
	// Recheck this exact primary version inside the final transaction, after
	// the verifier has run and before the clock is sampled again.
	s.evidence.primary, err = s.primaryReceipt()
	if err != nil {
		return false, err
	}
	if verifier != nil && record.AuthorityEpoch != "" {
		proofCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := proofCtx.Err(); err != nil {
			return false, errors.Join(ErrQuiescence, err)
		}
		if err := verifier.VerifyQuiescence(proofCtx, previous); err != nil {
			return false, errors.Join(ErrQuiescence, err)
		}
		if err := proofCtx.Err(); err != nil {
			return false, errors.Join(ErrQuiescence, err)
		}
	}
	// A recovered event with a verified RUNNING or CLEAN predecessor
	// identifies automatic interruption recovery. Trusted recovery first
	// transitions these markers to FAULTED.
	targetBoot := marker.boot
	if boot != nil {
		targetBoot = boot.target
	}
	return true, s.activateClock(marker, safetyRecovered, targetBoot, nil, bootCheck)
}

// A resource can cover the whole installation only if every redemption in
// authoritative history refers to its immutable enrollment.
func singleWorkloadResource(tx *sql.Tx) (Resource, error) {
	var id string
	err := tx.QueryRow(`SELECT r.id FROM resource_registry r
		WHERE (SELECT count(*) FROM resource_registry) = 1
		AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.grant_state = 'redeemed' AND g.resource <> r.id)
		AND NOT EXISTS (SELECT 1 FROM lifecycle_events e JOIN grants g USING (member, reward_day)
			WHERE e.kind = 'redeemed' AND g.resource <> r.id)`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Resource{}, nil
	}
	if err != nil {
		return Resource{}, err
	}
	return loadResource(tx, id)
}

// primaryReceipt correlates the evidence with the committed SQLite version
// under exclusive ownership, without an additional SQLite write. The file
// header's change counter and version-valid-for field are maintained by the
// SQLite DELETE-journal pager. This is a version witness, not a database
// content digest or a freshness anchor outside local storage.
func (s *Service) primaryReceipt() (string, error) {
	receipt, _, err := s.owner.readPrimaryReceipt()
	return receipt, err
}

func (o *serviceOwnership) verifiedMigration(predecessor string) bool {
	receipt, version, err := o.readPrimaryReceipt()
	return err == nil && receipt == predecessor && version >= 1 && version < lifecycleSchemaVersion
}

func (o *serviceOwnership) readPrimaryReceipt() (string, uint32, error) {
	var header [100]byte
	if _, err := o.database.ReadAt(header[:], 0); err != nil {
		return "", 0, fmt.Errorf("%w: read SQLite version receipt: %w", ErrStorage, err)
	}
	if string(header[:16]) != "SQLite format 3\x00" || header[18] != 1 || header[19] != 1 ||
		binary.BigEndian.Uint32(header[68:72]) != evidenceApplicationID ||
		!bytes.Equal(header[24:28], header[92:96]) {
		return "", 0, fmt.Errorf("%w: invalid SQLite version receipt", ErrStorage)
	}
	digest := sha256.Sum256(header[:])
	return hex.EncodeToString(digest[:]), binary.BigEndian.Uint32(header[60:64]), nil
}
