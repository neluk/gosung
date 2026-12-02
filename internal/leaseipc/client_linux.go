// Package leaseipc is the watchdog's client. It has no storage dependency.
package leaseipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"gosung/internal/lease"
	"gosung/internal/unixwire"
)

const DefaultDirectory = unixwire.DefaultDirectory
const AccessSocket = "access.sock"

type Client struct {
	Directory string
	ServerUID uint32
}

type request struct {
	Version   int    `json:"version"`
	Operation string `json:"op"`
	lease.Scope
	Nonce      string `json:"nonce"`
	Generation string `json:"generation,omitempty"`
	Session    string `json:"session,omitempty"`
	RunID      string `json:"run_id,omitempty"`
}

func (c Client) RequestLease(ctx context.Context, r lease.Request) (lease.Grant, error) {
	if !r.Valid() {
		return lease.Grant{}, lease.ErrInvalid
	}
	op := "acquire_lease"
	if r.Generation != "" {
		op = "renew_lease"
	}
	if r.RunID != "" {
		op = "bound_lease"
	}
	reply, err := unixwire.Exchange(ctx, c.Directory, AccessSocket, 0660, c.ServerUID, request{
		Version: unixwire.Version, Operation: op, Scope: r.Scope, Nonce: r.Nonce, Generation: r.Generation, Session: r.Session, RunID: r.RunID,
	})
	if err != nil {
		if errors.Is(err, unixwire.ErrInvalid) {
			err = errors.Join(lease.ErrInvalid, err)
		}
		return lease.Grant{}, err
	}
	return parseReply(reply)
}

func parseReply(reply []byte) (lease.Grant, error) {
	fields, valid := unixwire.Object(reply)
	var version int
	var success bool
	if !valid || json.Unmarshal(fields["version"], &version) != nil || version != unixwire.Version ||
		json.Unmarshal(fields["ok"], &success) != nil {
		return lease.Grant{}, lease.ErrInvalid
	}
	if success && unixwire.MatchesFields(fields, []string{"version", "ok", "lease"}) {
		return ParseGrant(fields["lease"])
	}
	var reason string
	if !success && unixwire.MatchesFields(fields, []string{"version", "ok", "error"}) &&
		json.Unmarshal(fields["error"], &reason) == nil && reason != "" {
		return lease.Grant{}, fmt.Errorf("%w: %s", lease.ErrDenied, reason)
	}
	return lease.Grant{}, lease.ErrInvalid
}

func ParseGrant(value json.RawMessage) (lease.Grant, error) {
	fields, ok := unixwire.Object(value)
	var grant lease.Grant
	if !ok || !unixwire.MatchesFields(fields, []string{
		"scope", "nonce", "generation", "session", "watchdog_uid", "boot_id", "issued_boot_ns",
		"expires_boot_ns", "session_end_boot_ns", "session_wall_end", "renewal_ns",
	}, "run_id") || !unixwire.MatchesObject(fields["scope"], []string{"member", "resource", "day"}) ||
		json.Unmarshal(value, &grant) != nil || !grant.Valid() {
		return lease.Grant{}, lease.ErrInvalid
	}
	return grant, nil
}
