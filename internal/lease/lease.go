// Package lease defines the bounded authorization shared by the controller,
// watchdog and resource-side gate.
package lease

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gosung/internal/clock"
)

const (
	MaxDuration = 5 * time.Second
	MaxRenewal  = 2 * time.Second
	MinDuration = 100 * time.Millisecond
	MinRenewal  = 50 * time.Millisecond
)

var (
	ErrDenied  = errors.New("lease explicitly denied")
	ErrInvalid = errors.New("invalid lease authorization")
	ErrExpired = errors.New("lease expired")
)

type Timing struct {
	Duration time.Duration
	Renewal  time.Duration
}

func DefaultTiming() Timing { return Timing{Duration: MaxDuration, Renewal: MaxRenewal} }

func (t Timing) Valid() bool {
	return t.Duration >= MinDuration && t.Duration <= MaxDuration &&
		t.Renewal >= MinRenewal && t.Renewal <= MaxRenewal && t.Renewal < t.Duration
}

type Scope struct {
	Member   string `json:"member"`
	Resource string `json:"resource"`
	Day      string `json:"day"`
}

func (s Scope) Valid() bool {
	day, err := time.Parse(time.DateOnly, s.Day)
	return ValidMember(s.Member) && ValidResource(s.Resource) &&
		err == nil && day.Year() > 0 && day.Format(time.DateOnly) == s.Day
}

func ValidMember(value string) bool {
	if len(value) == 0 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, c := range value {
		if unicode.IsControl(c) || c == utf8.RuneError {
			return false
		}
	}
	return true
}

func ValidResource(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i, c := range []byte(value) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if i == 0 || (c != '-' && c != '_' && c != '.' && c != ':') {
			return false
		}
	}
	return true
}

func NewToken() string {
	var bits [16]byte
	rand.Read(bits[:])
	return hex.EncodeToString(bits[:])
}

func ValidToken(token string) bool {
	if len(token) != 32 {
		return false
	}
	for _, c := range []byte(token) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type Request struct {
	RunID      string
	Scope      Scope
	Nonce      string
	Generation string
	Session    string
}

func (r Request) Valid() bool {
	return r.Scope.Valid() && ValidToken(r.Nonce) &&
		(r.RunID == "" || ValidToken(r.RunID) && ValidToken(r.Generation) && ValidToken(r.Session)) &&
		(r.Generation == "" && r.Session == "" || ValidToken(r.Generation) && ValidToken(r.Session))
}

type Grant struct {
	RunID       string        `json:"run_id,omitempty"`
	Scope       Scope         `json:"scope"`
	Nonce       string        `json:"nonce"`
	Generation  string        `json:"generation"`
	Session     string        `json:"session"`
	WatchdogUID uint32        `json:"watchdog_uid"`
	BootID      string        `json:"boot_id"`
	Issued      time.Duration `json:"issued_boot_ns"`
	Expires     time.Duration `json:"expires_boot_ns"`
	SessionEnd  time.Duration `json:"session_end_boot_ns"`
	WallEnd     time.Time     `json:"session_wall_end"`
	Renewal     time.Duration `json:"renewal_ns"`
}

func (g Grant) Valid() bool {
	return (g.RunID == "" || ValidToken(g.RunID)) && g.Scope.Valid() && ValidToken(g.Nonce) && ValidToken(g.Generation) && ValidToken(g.Session) &&
		g.WatchdogUID != 0 && g.WatchdogUID != ^uint32(0) && clock.ValidBootID(g.BootID) &&
		g.Issued >= 0 && g.Expires > g.Issued && g.Expires-g.Issued <= MaxDuration &&
		g.Expires <= g.SessionEnd && clock.ValidWall(g.WallEnd) &&
		g.Renewal >= MinRenewal && g.Renewal <= MaxRenewal
}

// Permit travels only over the watchdog's private inherited enforcement pipe.
// The resource side recomputes the local bound from the original timing.
type Permit struct {
	Grant
	Requested time.Duration `json:"requested_boot_ns"`
}

func (p Permit) Deadline() time.Duration {
	// Requested <= Issued, so the sum is bounded by Expires.
	return p.Requested + (p.Expires - p.Issued)
}

func (p Permit) Live(scope Scope, uid uint32, sample clock.Observation) bool {
	return p.Grant.Valid() && p.Scope == scope && p.WatchdogUID == uid &&
		p.Requested >= 0 && p.Requested <= p.Issued && sample.Validate() == nil &&
		sample.BootID == p.BootID && sample.BootAfter >= p.Issued &&
		sample.BootAfter < p.Deadline() && sample.Wall.Before(p.WallEnd)
}

func (p Permit) Follows(prior Permit) bool {
	return p.RunID == prior.RunID && p.Generation == prior.Generation && p.BootID == prior.BootID && p.Session == prior.Session &&
		p.SessionEnd == prior.SessionEnd && p.WallEnd.Equal(prior.WallEnd) &&
		p.Nonce != prior.Nonce && p.Requested > prior.Requested && p.Issued > prior.Issued
}

// Accept correlates a single response with a request sent on the same
// authenticated connection. Starting the lifetime before send charges all
// request, processing and response delay against the original lease.
func Accept(r Request, g Grant, uid uint32, before, after clock.Observation) (Permit, error) {
	if !r.Valid() || !g.Valid() || before.Validate() != nil || after.Validate() != nil ||
		before.BootID != after.BootID || g.BootID != before.BootID || after.BootBefore < before.BootAfter ||
		g.Issued < before.BootBefore || g.Issued > after.BootAfter ||
		g.RunID != r.RunID || g.Scope != r.Scope || g.Nonce != r.Nonce || g.WatchdogUID != uid ||
		(r.Generation != "" && (r.Generation != g.Generation || r.Session != g.Session)) {
		return Permit{}, ErrInvalid
	}
	p := Permit{Grant: g, Requested: before.BootBefore}
	if !p.Live(r.Scope, uid, after) {
		return Permit{}, ErrExpired
	}
	return p, nil
}

// Bound computes the absolute suspend-aware lease end from trusted controller
// timing and both remaining session bounds.
func Bound(start, observed, sessionEnd, wallRemaining, duration time.Duration) (time.Duration, error) {
	if start < 0 || observed < start || sessionEnd <= observed || wallRemaining <= 0 ||
		duration <= 0 || duration > MaxDuration {
		return 0, ErrExpired
	}
	remaining := min(sessionEnd-observed, wallRemaining, duration)
	if start > time.Duration(math.MaxInt64)-remaining || start+remaining <= observed {
		return 0, ErrExpired
	}
	return start + remaining, nil
}
