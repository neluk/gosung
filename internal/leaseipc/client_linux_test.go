package leaseipc

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"gosung/internal/lease"
)

func TestLeaseReplySchemaAndDowngrade(t *testing.T) {
	grant := lease.Grant{
		Scope: lease.Scope{Member: "member", Resource: "desk", Day: "2025-04-03"},
		Nonce: lease.NewToken(), Session: lease.NewToken(), Generation: lease.NewToken(), WatchdogUID: 1001,
		BootID: "11111111-1111-4111-8111-111111111111", Issued: time.Second, Expires: 6 * time.Second,
		SessionEnd: time.Minute, WallEnd: time.Date(2025, 4, 3, 12, 0, 0, 0, time.UTC), Renewal: lease.MaxRenewal,
	}
	serialized, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	response := `{"version":1,"ok":true,"lease":` + string(serialized) + "}"
	if got, err := parseReply([]byte(response)); err != nil || got != grant {
		t.Fatalf("valid lease response = %+v, %v", got, err)
	}
	for _, wire := range []string{
		`{"version":1,"ok":true,"admitted":true}`,
		`{"version":2,"ok":true,"lease":` + string(serialized) + "}",
		`{"version":1,"ok":true,"lease":null}`,
		`{"version":1,"ok":true,"lease":{},"session":{}}`,
		`{"version":1,"ok":true,"lease":{"watchdog_uid":1001,"watchdog_uid":1002}}`,
		`{"version":1,"ok":false,"error":"denied","lease":{}}`,
	} {
		if _, err := parseReply([]byte(wire)); !errors.Is(err, lease.ErrInvalid) {
			t.Errorf("invalid reply %s = %v", wire, err)
		}
	}
	if _, err := parseReply([]byte(`{"version":1,"ok":false,"error":"locked"}`)); !errors.Is(err, lease.ErrDenied) {
		t.Fatalf("explicit denial = %v", err)
	}
}
