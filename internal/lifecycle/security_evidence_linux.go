package lifecycle

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

var errSecurityEvidence = errors.New("security-operation evidence unavailable or inconsistent")

const (
	evidenceVersion     = 1
	evidenceLimit       = 4096
	evidencePending     = "pending"
	evidenceSettled     = "settled"
	evidenceFaulted     = "faulted"
	evidenceSuffix      = ".evidence"
	evidenceHeadSuffix  = ".evidence-head"
	evidenceStageSuffix = ".evidence-next"
)

type evidenceCheckpoint struct {
	State safetyState
	Event int64
	Boot  string
}

func checkpointOf(marker safetyMarker) evidenceCheckpoint {
	return evidenceCheckpoint{marker.state, marker.event, marker.boot}
}

type evidenceReference struct {
	Sequence uint64
	Digest   [sha256.Size]byte
	Reason   string
}

type evidenceRecord struct {
	Version      int
	Installation string
	Policy       string
	Epoch        string
	Sequence     uint64
	Previous     [sha256.Size]byte
	Intent       uint64
	Operation    string
	State        string
	Reason       string
	Enrolled     bool
	Quiescing    bool
	Checkpoint   evidenceCheckpoint
	BlockedBy    evidenceReference
	Cleared      evidenceReference
	// These fields are absent in Phase 1B evidence. Opening SQLite must
	// preserve the prior receipt until startup classifies that predecessor.
	Primary        string           `json:",omitempty"`
	AuthorityEpoch string           `json:",omitempty"`
	Copy           recoveryCopy     `json:",omitzero"`
	Fence          consumptionFence `json:",omitzero"`
	FenceClock     recoveryClock    `json:",omitzero"`
	Restored       bool             `json:",omitempty"`
}

// securityEvidence is owned by the service directory lock and serialized by
// Service.mu after open. The head witnesses the exact record. A mismatch has
// no fallback, including to an apparently settled older record.
type securityEvidence struct {
	owner          *serviceOwnership
	base           string
	epoch          string
	installation   string
	policy         string
	current        evidenceRecord
	digest         [sha256.Size]byte
	checkpoint     evidenceCheckpoint
	primary        string
	authorityEpoch string
	copy           recoveryCopy
	fence          consumptionFence
	fenceClock     recoveryClock
	restored       bool
	quiescing      bool
	writeErr       error
	replaceFile    func(string, []byte) error
	backup         func(*sql.DB, string) error
	move           func(string, string) error
}

func openSecurityEvidence(owner *serviceOwnership, path, policyIdentity string) (*securityEvidence, error) {
	e := &securityEvidence{owner: owner, base: filepath.Base(path), epoch: lease.NewToken(), policy: policyIdentity}
	e.replaceFile = e.replace
	e.backup, e.move = sqliteBackup, e.renameRecoveryFile
	record, digest, err := e.read()
	if err != nil {
		return nil, err
	}
	if record.Sequence == 0 {
		if owner.database == nil {
			return nil, fmt.Errorf("%w: missing primary and evidence", errSecurityEvidence)
		}
		// This is a rejection check only. SQLite verifies the binding inside
		// its open transaction after the first evidence intent is durable.
		var applicationID [4]byte
		n, err := owner.database.ReadAt(applicationID[:], 68)
		if (err != nil && !errors.Is(err, io.EOF)) || n != 0 && n != len(applicationID) {
			return nil, fmt.Errorf("%w: read database enrollment: %v", errSecurityEvidence, err)
		}
		if binary.BigEndian.Uint32(applicationID[:]) != 0 {
			return nil, fmt.Errorf("%w: enrolled database has no evidence", errSecurityEvidence)
		}
		e.installation = lease.NewToken()
		return e, nil
	}
	if record.Policy != policyIdentity {
		return nil, fmt.Errorf("%w: evidence policy identity differs", errSecurityEvidence)
	}
	e.installation = record.Installation
	e.current, e.digest = record, digest
	e.checkpoint = record.Checkpoint
	e.primary, e.authorityEpoch = record.Primary, record.AuthorityEpoch
	e.copy, e.fence, e.fenceClock, e.restored = record.Copy, record.Fence, record.FenceClock, record.Restored
	return e, nil
}

func (e *securityEvidence) read() (evidenceRecord, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if _, err := e.readFile(e.base + evidenceStageSuffix); !errors.Is(err, os.ErrNotExist) {
		return evidenceRecord{}, zero, fmt.Errorf("%w: interrupted evidence publication: %v", errSecurityEvidence, err)
	}
	data, recordErr := e.readFile(e.base + evidenceSuffix)
	head, headErr := e.readFile(e.base + evidenceHeadSuffix)
	if errors.Is(recordErr, os.ErrNotExist) && errors.Is(headErr, os.ErrNotExist) {
		return evidenceRecord{}, zero, nil
	}
	if err := errors.Join(recordErr, headErr); err != nil {
		return evidenceRecord{}, zero, fmt.Errorf("%w: read evidence pair: %v", errSecurityEvidence, err)
	}
	var record evidenceRecord
	if err := json.Unmarshal(data, &record); err != nil || !record.valid() {
		return evidenceRecord{}, zero, fmt.Errorf("%w: invalid evidence record", errSecurityEvidence)
	}
	canonical, err := json.Marshal(record)
	digest := sha256.Sum256(data)
	if err != nil || !bytes.Equal(data, canonical) || !bytes.Equal(head, evidenceHead(record.Sequence, digest)) {
		return evidenceRecord{}, zero, fmt.Errorf("%w: evidence encoding or head mismatch", errSecurityEvidence)
	}
	return record, digest, nil
}

func (r evidenceRecord) valid() bool {
	zero := [sha256.Size]byte{}
	switch {
	case r.Version != evidenceVersion || !lease.ValidToken(r.Installation) || !lease.ValidToken(r.Epoch) || r.Policy == "":
		return false
	case r.Sequence == 0 || r.Intent == 0 || (r.Sequence == 1) != (r.Previous == zero):
		return false
	case !r.BlockedBy.validBefore(r.Sequence) || !r.Cleared.validBefore(r.Sequence):
		return false
	}
	switch r.Operation {
	case "open", "startup", "recover", "authorize", "inspect", "clock_status", "registry", "terminate", "drain", "shutdown":
	default:
		return false
	}
	if r.Checkpoint != (evidenceCheckpoint{}) {
		c := r.Checkpoint
		if c.Event <= 0 || c.State != safetyClean && c.State != safetyRunning || !clock.ValidBootID(c.Boot) {
			return false
		}
	}
	if r.Primary != "" {
		digest, err := hex.DecodeString(r.Primary)
		if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != r.Primary {
			return false
		}
	}
	if r.AuthorityEpoch != "" && (!lease.ValidToken(r.AuthorityEpoch) ||
		r.Primary == "" || r.Checkpoint.State != safetyRunning && r.Checkpoint.State != safetyClean) {
		return false
	}
	if r.Copy != (recoveryCopy{}) && (!r.Copy.valid(r.Checkpoint.Boot, r.Sequence) ||
		r.Copy.Revision.Safety != r.Checkpoint.Event) {
		return false
	}
	if r.Fence == (consumptionFence{}) {
		if r.FenceClock != (recoveryClock{}) {
			return false
		}
	} else if !r.Fence.valid() || r.Copy.Slot == 0 || r.Copy.Primary != r.Primary {
		return false
	} else if _, _, err := r.FenceClock.observation(r.Checkpoint.Boot); err != nil {
		return false
	}
	if r.Restored && r.Copy.Slot == 0 {
		return false
	}
	switch r.State {
	case evidencePending:
		return r.Intent == r.Sequence && r.Reason == ""
	case evidenceSettled:
		return r.Sequence-1 == r.Intent && r.Reason == "" && r.Enrolled
	case evidenceFaulted:
		return r.Sequence-1 == r.Intent && validEvidenceFault(r.Reason)
	default:
		return false
	}
}

func (r evidenceReference) validBefore(sequence uint64) bool {
	if r.Sequence == 0 {
		return r == (evidenceReference{})
	}
	return r.Digest != [sha256.Size]byte{} && r.Sequence < sequence &&
		(r.Reason == "unresolved" || validEvidenceFault(r.Reason))
}

func validEvidenceFault(reason string) bool {
	if subtype, ok := strings.CutPrefix(reason, "clock:"); ok {
		return validFaultReason(faultReason(subtype))
	}
	switch safetyEvent(reason) {
	case safetyClockFault, safetyStorageFailure, safetyQuiescenceFailed, safetyUnverified:
		return true
	}
	return false
}

func evidenceHead(sequence uint64, digest [sha256.Size]byte) []byte {
	head := make([]byte, 8+len(digest))
	binary.BigEndian.PutUint64(head, sequence)
	copy(head[8:], digest[:])
	return head
}

func (e *securityEvidence) readFile(name string) ([]byte, error) {
	fd, err := syscall.Openat(int(e.owner.directory.Fd()), name,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !ownedByService(info) || info.Mode().Perm() != 0600 ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() > evidenceLimit {
		return nil, errors.New("evidence must be a bounded, private, singly linked regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, evidenceLimit+1))
	if err == nil && len(data) > evidenceLimit {
		return nil, errors.New("evidence exceeded its size limit")
	}
	return data, err
}

func (e *securityEvidence) replace(name string, data []byte) error {
	dir := int(e.owner.directory.Fd())
	stage := e.base + evidenceStageSuffix
	fd, err := syscall.Openat(dir, stage,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), stage)
	if err := file.Chmod(0600); err != nil {
		return errors.Join(err, file.Close())
	}
	_, writeErr := file.Write(data)
	var syncErr error
	if writeErr == nil {
		syncErr = file.Sync()
	}
	if err := errors.Join(writeErr, syncErr, file.Close()); err != nil {
		// Keep an uncertain stage visible. No later replacement may silently
		// treat an interruption as a fresh write.
		return err
	}
	if err := syscall.Renameat(dir, stage, dir, name); err != nil {
		return err
	}
	return e.owner.directory.Sync()
}

func (e *securityEvidence) publish(next evidenceRecord) error {
	if err := e.owner.verify(); err != nil {
		return err
	}
	record, digest, err := e.read()
	if err != nil {
		return err
	}
	if record != e.current || digest != e.digest {
		return fmt.Errorf("%w: evidence changed under the owner", errSecurityEvidence)
	}
	next.Sequence = e.current.Sequence + 1
	next.Previous = e.digest
	if next.State == evidencePending {
		next.Intent = next.Sequence
	}
	if e.current.Sequence == ^uint64(0) || !next.valid() {
		return fmt.Errorf("%w: invalid evidence transition", errSecurityEvidence)
	}
	data, err := json.Marshal(next)
	if err != nil || len(data) > evidenceLimit {
		return fmt.Errorf("%w: encode evidence: %v", errSecurityEvidence, err)
	}
	digest = sha256.Sum256(data)
	if err := e.replaceFile(e.base+evidenceSuffix, data); err != nil {
		return fmt.Errorf("%w: publish evidence record: %v", errSecurityEvidence, err)
	}
	if err := e.replaceFile(e.base+evidenceHeadSuffix, evidenceHead(next.Sequence, digest)); err != nil {
		return fmt.Errorf("%w: publish evidence head: %v", errSecurityEvidence, err)
	}
	if err := e.owner.verify(); err != nil {
		return err
	}
	e.current, e.digest = next, digest
	return nil
}

func (e *securityEvidence) begin(operation string) error {
	next := e.current
	// Keep a diagnosed clock fault when a generic blocker is already
	// present. The new reference commits to the prior record, including
	// its blocker, and remains outstanding until trusted clearance.
	strongerClockFault := strings.HasPrefix(next.Reason, "clock:") &&
		!strings.HasPrefix(next.BlockedBy.Reason, "clock:")
	if next.State == evidenceFaulted && (next.BlockedBy.Sequence == 0 || strongerClockFault) {
		next.BlockedBy = evidenceReference{next.Sequence, e.digest, next.Reason}
	} else if next.BlockedBy.Sequence == 0 && (next.State == evidencePending || next.Quiescing && next.Epoch != e.epoch) {
		next.BlockedBy = evidenceReference{next.Sequence, e.digest, "unresolved"}
	}
	next.Version, next.Installation, next.Policy = evidenceVersion, e.installation, e.policy
	next.Epoch, next.Operation, next.State, next.Reason = e.epoch, operation, evidencePending, ""
	next.Quiescing = e.quiescing
	e.writeErr = e.publish(next)
	return e.writeErr
}

func (e *securityEvidence) settle(clear bool) error {
	if e.writeErr != nil {
		return e.writeErr
	}
	next := e.current
	if next.State != evidencePending {
		return errSecurityEvidence
	}
	next.State, next.Enrolled = evidenceSettled, true
	next.Checkpoint, next.Quiescing = e.checkpoint, e.quiescing
	next.Primary, next.AuthorityEpoch = e.primary, e.authorityEpoch
	next.Copy, next.Fence, next.FenceClock, next.Restored = e.copy, e.fence, e.fenceClock, e.restored
	if clear {
		next.Quiescing = false
		if next.BlockedBy.Sequence != 0 {
			next.Cleared, next.BlockedBy = next.BlockedBy, evidenceReference{}
		}
	}
	e.writeErr = e.publish(next)
	if e.writeErr == nil {
		e.quiescing = next.Quiescing
	}
	return e.writeErr
}

func (e *securityEvidence) fault(reason string) error {
	if e.writeErr != nil {
		return e.writeErr
	}
	next := e.current
	if next.State == evidenceFaulted {
		return nil
	}
	if next.State != evidencePending {
		return errSecurityEvidence
	}
	next.State, next.Reason = evidenceFaulted, reason
	e.writeErr = e.publish(next)
	return e.writeErr
}
