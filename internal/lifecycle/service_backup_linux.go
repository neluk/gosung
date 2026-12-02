package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mattn/go-sqlite3"
)

const recoveryCopyLimit = 32 << 20

type recoveryCopy struct {
	Slot       int
	Generation uint64
	Digest     string
	Primary    string
	Revision   recoveryRevision
	Clock      recoveryClock
}

func (c recoveryCopy) valid(boot string, sequence uint64) bool {
	if c.Slot < 1 || c.Slot > 2 || c.Generation == 0 || c.Generation >= sequence ||
		c.Generation > math.MaxInt64 || !validRecoveryDigest(c.Digest) || !validRecoveryDigest(c.Primary) {
		return false
	}
	_, _, err := c.Clock.observation(boot)
	return err == nil
}

func validRecoveryDigest(value string) bool {
	digest, err := hex.DecodeString(value)
	return err == nil && len(digest) == sha256.Size && hex.EncodeToString(digest) == value
}

func recoverySlot(base string, slot int) string {
	return fmt.Sprintf("%s.recovery-%d", base, slot)
}

func (e *securityEvidence) recoveryPath(name string) string {
	return filepath.Join(e.owner.directory.Name(), name)
}

// checkpointRecovery is called while the outcome is still guarded. Changes
// to the policy/audit streams rotate the copy. Fresh clock-only state is
// carried in the existing protected record without another full copy.
func (s *Service) checkpointRecovery(primary string) error {
	e := s.evidence
	var rev recoveryRevision
	var tail recoveryClock
	err := s.store.sqlite.transact(func(tx *sql.Tx) (error, error) {
		marker, err := loadSafety(tx)
		if err != nil {
			return nil, err
		}
		if e.checkpoint != checkpointOf(marker) || marker.boot == "" {
			return nil, errSafetyState
		}
		rev, err = readRecoveryRevision(tx)
		if err != nil {
			return nil, err
		}
		tail, err = readRecoveryClock(tx)
		if err != nil {
			return nil, err
		}
		return nil, nil
	})
	if err != nil {
		return err
	}
	copy := e.copy
	if copy.Slot == 0 || copy.Revision != rev {
		st, err := s.owner.database.Stat()
		if err != nil {
			return err
		}
		if st.Size() > recoveryCopyLimit {
			return errors.New("primary exceeds the configured recovery copy size limit")
		}
		slot := 1
		if copy.Slot == 1 {
			slot = 2
		}
		stage := e.base + ".recovery-next"
		if err := e.newRecoveryFile(stage); err != nil {
			return err
		}
		path := e.recoveryPath(stage)
		if err := e.backup(s.store.sqlite.db, path); err != nil {
			return err
		}
		digest, err := e.digestRecoveryFile(stage, io.Discard, true)
		if err != nil {
			return err
		}
		copy = recoveryCopy{Slot: slot, Generation: e.current.Sequence, Digest: digest, Revision: rev}
		if err := e.validateRecoveryImage(path, copy, s.store.policy); err != nil {
			return err
		}
		if err := e.move(stage, recoverySlot(e.base, slot)); err != nil {
			return err
		}
	}
	current, err := s.primaryReceipt()
	if err != nil {
		return err
	}
	if current != primary {
		return errors.New("primary changed during recovery copy publication")
	}
	copy.Primary, copy.Clock = primary, tail
	e.copy = copy
	return nil
}

func sqliteBackup(source *sql.DB, path string) (result error) {
	target, err := sql.Open("sqlite3", sqliteURI(path))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, target.Close()) }()
	dest, err := target.Conn(context.Background())
	if err != nil {
		return err
	}
	defer dest.Close()
	src, err := source.Conn(context.Background())
	if err != nil {
		return err
	}
	defer src.Close()
	return src.Raw(func(from any) error {
		return dest.Raw(func(to any) (err error) {
			backup, err := to.(*sqlite3.SQLiteConn).Backup("main", from.(*sqlite3.SQLiteConn), "main")
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, backup.Finish()) }()
			for attempt := 0; attempt < 3; attempt++ {
				done, err := backup.Step(-1)
				if err != nil || done {
					return err
				}
				if attempt < 2 {
					time.Sleep(time.Duration(attempt+1) * 50 * time.Millisecond)
				}
			}
			return errors.New("SQLite recovery copy did not finish")
		})
	})
}

func (e *securityEvidence) newRecoveryFile(name string) error {
	for _, old := range []string{name, name + "-journal"} {
		path := e.recoveryPath(old)
		if _, err := serviceDatabaseFile(path); err == nil {
			if err := os.Remove(path); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := os.OpenFile(e.recoveryPath(name), os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	return f.Close()
}

func (e *securityEvidence) renameRecoveryFile(from, to string) error {
	if err := e.owner.verify(); err != nil {
		return err
	}
	dir := int(e.owner.directory.Fd())
	if err := syscall.Renameat(dir, from, dir, to); err != nil {
		return err
	}
	return e.owner.directory.Sync()
}

func (e *securityEvidence) digestRecoveryFile(name string, out io.Writer, sync bool) (string, error) {
	path := e.recoveryPath(name)
	info, err := serviceDatabaseFile(path)
	if err != nil {
		return "", err
	}
	flags := os.O_RDONLY
	if sync {
		flags = os.O_RDWR
	}
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() <= 0 || opened.Size() > recoveryCopyLimit {
		return "", errors.New("invalid recovery image file or size")
	}
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, digest), io.LimitReader(f, recoveryCopyLimit+1))
	if err != nil {
		return "", err
	}
	if n != opened.Size() {
		return "", errors.New("recovery image changed during read")
	}
	if sync {
		if err := f.Sync(); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func immutableSQLiteURI(path string) string {
	uri, _ := url.Parse(sqliteURI(path))
	query := uri.Query()
	query.Set("mode", "ro")
	query.Set("immutable", "1")
	query.Set("_txlock", "deferred")
	uri.RawQuery = query.Encode()
	return uri.String()
}
