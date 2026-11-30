package ipc

import (
	"context"
	"errors"
	"os"
	"testing"

	"gosung/internal/lease"
	"gosung/internal/lifecycle"
)

func TestWatchdogIPCBindsPeerAndDeniesCleanAfterPublication(t *testing.T) {
	uid := uint32(os.Geteuid())
	if uid == 0 {
		t.Skip("the IPC access endpoint requires an unprivileged peer UID")
	}
	f := setup(t)
	adapter := nextUID(uid)
	if err := f.service.EnrollResource(lifecycle.Resource{ID: "desk", AdapterUID: adapter, WatchdogUID: uid}, 0); err != nil {
		t.Fatal(err)
	}
	s, err := listen(f.service, f.dir, uint32(os.Getegid()), peerRoles{daemon: ^uint32(0)}, requestTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	client := WatchdogClient{Directory: f.dir, ServerUID: uid}
	req := lease.Request{Scope: lease.Scope{Member: "alice", Resource: "desk", Day: testDay}, Nonce: lease.NewToken()}
	if _, err := client.RequestLease(context.Background(), req); !errors.Is(err, lease.ErrDenied) {
		t.Fatalf("locked lease = %v", err)
	}
	if err := f.service.Recover(); err != nil {
		t.Fatal(err)
	}
	id, err := f.service.IssueSimulated("alice", "desk", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.AdapterSession(adapter, id, lifecycle.AdapterRedeem); err != nil {
		t.Fatal(err)
	}
	callAccess(t, f.dir, Admit, "alice", "desk", forbidden)
	callAccess(t, f.dir, Redeem, "alice", "desk", forbidden)
	callAccess(t, f.dir, Terminate, "alice", "desk", forbidden)

	reply, err := client.RequestLease(context.Background(), req)
	if err != nil || !reply.Valid() || reply.Scope != req.Scope || reply.WatchdogUID != uid ||
		reply.Nonce != req.Nonce || reply.Expires-reply.Issued != lease.MaxDuration {
		t.Fatalf("watchdog lease = %+v, %v", reply, err)
	}
	bad := req
	bad.Scope.Resource = "unknown"
	if _, err := client.RequestLease(context.Background(), bad); !errors.Is(err, lease.ErrDenied) {
		t.Fatalf("cross-resource lease = %v", err)
	}
	req.Generation, req.Session, req.Nonce = reply.Generation, reply.Session, lease.NewToken()
	if status, err := f.service.RevokeBy(id, 0); err != nil || status.Session != lifecycle.SessionForfeited {
		t.Fatalf("revocation = %+v, %v", status, err)
	}
	if _, err := client.RequestLease(context.Background(), req); !errors.Is(err, lease.ErrDenied) {
		t.Fatalf("renewal after revocation = %v", err)
	}
	if err := s.Shutdown(context.Background()); !errors.Is(err, lifecycle.ErrQuiescence) {
		t.Fatalf("publication with no independent termination evidence = %v", err)
	}
	opened, err := lifecycle.OpenServiceWithClock(f.path, f.policy, stableClock{}, false)
	if opened == nil || !errors.Is(err, lifecycle.ErrServiceLocked) {
		t.Fatalf("reopened after a potentially outstanding lease: %v", err)
	}
	defer opened.Close()
	if info := opened.Diagnostics(); info.Marker != "FAULTED" {
		t.Fatalf("shutdown cleared unsafe durable state: %+v", info)
	}
}

func TestLeaseIPCStrictFields(t *testing.T) {
	nonce := lease.NewToken()
	base := `{"version":1,"op":"acquire_lease","member":"alice","resource":"desk","day":"2025-04-03","nonce":"` + nonce + `"`
	for name, wire := range map[string]string{
		"trusted timestamp":                   base + `,"requested_boot_ns":1}`,
		"watchdog assertion":                  base + `,"watchdog_uid":1000}`,
		"duplicated nonce":                    base + `,"nonce":"` + lease.NewToken() + `"}`,
		"generation on acquisition":           base + `,"generation":"` + lease.NewToken() + `"}`,
		"ordinary admission carrying a nonce": `{"version":1,"op":"admit","member":"alice","resource":"desk","day":"2025-04-03","nonce":"` + nonce + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, issue := parseRequest([]byte(wire), access); issue != invalidRequest {
				t.Fatalf("unexpected validator result %q", issue)
			}
		})
	}
	if _, issue := parseRequest([]byte(base+"}"), admin); issue != forbidden {
		t.Fatalf("watchdog operation used administrator socket: %q", issue)
	}
	if r, err := parseResponse([]byte(`{"version":1,"ok":true,"admitted":true}`)); err != nil || r.Lease != nil {
		t.Fatalf("ordinary admission became an enforcement lease: %+v, %v", r, err)
	}
}
