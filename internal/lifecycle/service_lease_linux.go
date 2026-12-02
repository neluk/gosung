package lifecycle

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"gosung/internal/lease"
	"gosung/internal/policy"
)

// WatchdogLease uses the kernel-authenticated peer UID supplied by the
// transport. Registration, clock validation, session expiry/revocation and
// the safety marker are checked inside a single service-owned transaction.
func (s *Service) WatchdogLease(uid uint32, request lease.Request, timing lease.Timing) (lease.Grant, error) {
	if uid == 0 || uid == ^uint32(0) || !request.Valid() || !timing.Valid() {
		return lease.Grant{}, ErrInvalidInput
	}
	id := scopeGrantID(request.Scope)
	return authorize(s, func(store *DurableStore) (lease.Grant, error) {
		if request.Generation != "" && request.Generation != s.generation {
			return lease.Grant{}, ErrDenied
		}
		var result lease.Grant
		err := store.sqlite.withAccessClock(func(tx *sql.Tx, sample clockView) (error, error) {
			resource, err := loadResource(tx, id.Resource)
			if errors.Is(err, sql.ErrNoRows) || err == nil && uid != resource.WatchdogUID {
				return ErrAdapterDenied, nil
			}
			if err != nil {
				return nil, err
			}
			key := memberDay{member: id.Member, day: id.Day}
			op := grantTransaction{tx: tx, store: store}
			decision := op.update(key, func(g *grant) (*grant, error) {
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
				session := sessionFingerprint(g)
				if request.Session != "" && request.Session != session {
					return nil, ErrDenied
				}
				expiry, err := lease.Bound(sample.BootBefore, sample.BootAfter, g.bootDeadline,
					g.deadline.Sub(sample.wallHigh), timing.Duration)
				if err != nil {
					return nil, ErrDenied
				}
				result = lease.Grant{
					RunID: request.RunID, Scope: request.Scope, Nonce: request.Nonce, Generation: s.generation, Session: session,
					WatchdogUID: uid, BootID: sample.BootID, Issued: sample.BootBefore, Expires: expiry,
					SessionEnd: g.bootDeadline, WallEnd: g.deadline, Renewal: timing.Renewal,
				}
				return nil, nil
			})
			return decision, op.failure
		})
		if err != nil {
			return lease.Grant{}, err
		}
		return result, nil
	})
}

func scopeGrantID(scope lease.Scope) GrantID {
	wallDay, _ := time.Parse(time.DateOnly, scope.Day)
	return GrantID{Member: scope.Member, Resource: scope.Resource,
		Day: policy.Date{Year: wallDay.Year(), Month: wallDay.Month(), Day: wallDay.Day()}}
}

func checkLeaseSession(store *DurableStore, id GrantID, g *grant, sample clockView) (grant, error) {
	next := *g
	day, err := store.policy.CalendarDay(sample.wallHigh)
	if err != nil {
		return grant{}, err
	}
	err = next.evaluate(store.policy, id, day, sample.Wall, &sample)
	return next, err
}

// One immutable redemption exists per grant. The fingerprint explicitly
// binds that redemption's original wall and elapsed deadlines and boot.
func sessionFingerprint(g *grant) string {
	encoded, _ := json.Marshal(g.id)
	digest := sha256.New()
	digest.Write(encoded)
	digest.Write(encodeTime(g.redeemedAt))
	digest.Write(encodeTime(g.deadline))
	digest.Write([]byte(g.bootID))
	digest.Write(encodeTime(time.Unix(0, int64(g.bootStarted))))
	digest.Write(encodeTime(time.Unix(0, int64(g.bootDeadline))))
	return hex.EncodeToString(digest.Sum(nil)[:16])
}
