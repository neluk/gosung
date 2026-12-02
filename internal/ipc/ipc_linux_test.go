package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/policy"
	"gosung/internal/unixwire"
)

const testDay = "2025-04-03"

type stableClock struct{}

func (stableClock) Observe() (clock.Observation, error) {
	return clock.Observation{
		Wall: time.Date(2025, 4, 3, 11, 0, 0, 0, time.UTC), BootID: "22222222-2222-4222-8222-222222222222",
		BootBefore: time.Hour, BootAfter: time.Hour,
	}, nil
}

type fixture struct {
	service *lifecycle.Service
	path    string
	dir     string
	policy  policy.Policy
}

func setup(t *testing.T) fixture {
	t.Helper()
	root, err := os.MkdirTemp("", "gosung-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	dbDir, socketDir := filepath.Join(root, "db"), filepath.Join(root, "run")
	if err := os.Mkdir(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(socketDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketDir, 0750); err != nil {
		t.Fatal(err)
	}
	p, err := policy.ParseYAML([]byte("timezone: UTC\nreward_minutes: 30\ndaily_cutoff: '19:00'\n"))
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dbDir, "gosung.sqlite")
	service, err := lifecycle.OpenServiceWithClock(db, p, stableClock{}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	return fixture{service, db, socketDir, p}
}

func start(t *testing.T, f fixture, uid uint32, timeout time.Duration) *Server {
	t.Helper()
	s, err := listen(f.service, f.dir, uint32(os.Getegid()), peerRoles{administrator: uid, daemon: ^uint32(0)}, timeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil && !errors.Is(err, lifecycle.ErrQuiescence) {
			t.Errorf("IPC shutdown: %v", err)
		}
	})
	return s
}

func callAdmin(t *testing.T, directory string, request Request, want string) Response {
	t.Helper()
	request.Version = Version
	got, err := AdminRequest(context.Background(), directory, uint32(os.Geteuid()), request)
	if err != nil || got.Error != want || got.OK != (want == "") {
		t.Fatalf("admin %s = %+v, %v; want %q", request.Operation, got, err, want)
	}
	return got
}

func requestRaw(t *testing.T, directory, socket, wire string) Response {
	t.Helper()
	conn := dialTest(t, directory, socket)
	defer conn.Close()
	_, writeErr := io.WriteString(conn, wire)
	data, err := unixwire.ReadFrame(conn)
	if err != nil {
		t.Fatal(errors.Join(writeErr, err))
	}
	got, err := parseResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func dialTest(t *testing.T, directory, socket string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("unix", filepath.Join(directory, socket), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return conn
}

func callAccess(t *testing.T, directory string, op Operation, member, resource, want string) Response {
	t.Helper()
	request, err := unixwire.EncodeFrame(Request{Version: Version, Operation: op, Member: member, Resource: resource, Day: testDay})
	if err != nil {
		t.Fatal(err)
	}
	got := requestRaw(t, directory, accessSocket, string(request))
	if got.Error != want || got.OK != (want == "") {
		t.Fatalf("access %s = %+v; want %q", op, got, want)
	}
	return got
}

func TestAdministratorIPCAndCredentialSeparation(t *testing.T) {
	f := setup(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	s := start(t, f, uid, requestTimeout)
	for _, want := range []struct {
		name  string
		mode  os.FileMode
		group uint32
	}{
		{adminSocket, 0600, gid}, {accessSocket, 0660, gid},
	} {
		info, err := os.Lstat(filepath.Join(f.dir, want.name))
		if err != nil {
			t.Fatal(err)
		}
		owner, group := unixwire.UIDGID(info)
		if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != want.mode || owner != uid || group != want.group {
			t.Fatalf("%s metadata = %s uid=%d gid=%d", want.name, info.Mode(), owner, group)
		}
	}
	if second, err := listen(f.service, f.dir, gid, peerRoles{administrator: uid}, requestTimeout); second != nil || err == nil {
		t.Fatalf("second IPC owner obtained runtime path: %p, %v", second, err)
	}
	status := callAdmin(t, f.dir, Request{Operation: ServiceStatus}, "")
	if status.Service == nil || status.Service.State != "LOCKED" || status.Service.Marker != "UNINITIALIZED" || status.Service.Clock.Initialized {
		t.Fatalf("fresh status = %+v", status.Service)
	}
	a, w := nextUID(uid), nextUID(nextUID(uid))
	resource := Request{Operation: EnrollResource, Resource: "desktop-1", AdapterUID: &a, WatchdogUID: &w}
	callAdmin(t, f.dir, resource, "")
	callAdmin(t, f.dir, resource, "")
	conflict := resource
	conflict.Resource, conflict.AdapterUID, conflict.WatchdogUID = "other", &w, &a
	callAdmin(t, f.dir, conflict, "conflict")
	got := callAdmin(t, f.dir, Request{Operation: InspectResource, Resource: "desktop-1"}, "")
	if got.Resource == nil || got.Resource.AdapterUID != a || got.Resource.WatchdogUID != w {
		t.Fatalf("resource query = %+v", got)
	}
	callAdmin(t, f.dir, Request{Operation: Recover}, "denied")
	callAdmin(t, f.dir, Request{Operation: IssueSimulated, Member: "alice", Resource: "desktop-1"}, "locked")
	callAdmin(t, f.dir, Request{Operation: Initialize}, "")
	callAdmin(t, f.dir, Request{Operation: Initialize}, "locked")
	callAdmin(t, f.dir, Request{Operation: IssueSimulated, Member: "alice", Resource: "unknown"}, forbidden)
	issued := callAdmin(t, f.dir, Request{Operation: IssueSimulated, Member: "alice", Resource: "desktop-1"}, "")
	if issued.Grant == nil || issued.Grant.Day != testDay {
		t.Fatalf("simulation = %+v", issued.Grant)
	}
	if got := requestRaw(t, f.dir, adminSocket, "{\"version\":1,\"op\":\"admit\",\"member\":\"alice\",\"resource\":\"desktop-1\",\"day\":\"2025-04-03\"}\n"); got.Error != forbidden {
		t.Fatalf("adapter operation on administrator socket = %+v", got)
	}
	callAccess(t, f.dir, Admit, "alice", "desktop-1", forbidden)
	id := Request{Member: "alice", Resource: "desktop-1", Day: testDay}.grantID()
	original, err := f.service.AdapterSession(a, id, lifecycle.AdapterRedeem)
	if err != nil || original.Session != lifecycle.SessionActive {
		t.Fatalf("trusted test redemption = %+v, %v", original, err)
	}
	if _, err := f.service.AdapterSession(w, id, lifecycle.AdapterStatus); !errors.Is(err, lifecycle.ErrAdapterDenied) {
		t.Fatalf("watchdog UID used adapter API: %v", err)
	}
	revoked := callAdmin(t, f.dir, Request{Operation: RevokeSession, Member: id.Member, Resource: id.Resource, Day: testDay}, "")
	if revoked.Session == nil || revoked.Session.State != lifecycle.SessionForfeited || revoked.Session.RemainingNS != 0 ||
		revoked.Session.Deadline != original.Deadline.Format(time.RFC3339Nano) {
		t.Fatalf("revocation = %+v", revoked.Session)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{adminSocket, accessSocket} {
		if _, err := os.Lstat(filepath.Join(f.dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("socket remained after shutdown: %v", err)
		}
	}
	opened, err := lifecycle.OpenServiceWithClock(f.path, f.policy, stableClock{}, false)
	if err != nil || opened.State() != lifecycle.ServiceReady {
		t.Fatalf("clean same-boot restart = %v", err)
	}
	defer opened.Close()
	persisted, err := opened.InspectResource("desktop-1")
	if err != nil || persisted != *got.Resource {
		t.Fatalf("reopened registry = %+v, %v", persisted, err)
	}
}

func nextUID(uid uint32) uint32 {
	if uid >= ^uint32(0)-1 {
		return 1
	}
	return uid + 1
}

func TestAdapterIPCResourceScopeAndUnsafePublication(t *testing.T) {
	uid := uint32(os.Geteuid())
	if uid == 0 {
		t.Skip("kernel adapter connection requires an unprivileged test UID")
	}
	f := setup(t)
	second, watchdog := nextUID(uid), nextUID(nextUID(uid))
	for _, resource := range []lifecycle.Resource{
		{ID: "desktop-a", AdapterUID: uid, WatchdogUID: watchdog},
		{ID: "desktop-b", AdapterUID: second, WatchdogUID: watchdog},
	} {
		if err := f.service.EnrollResource(resource, 0); err != nil {
			t.Fatal(err)
		}
	}
	// The test process connects with its real kernel UID. This private
	// listener fixture reserves a different UID for the daemon role.
	s, err := listen(f.service, f.dir, uint32(os.Getegid()), peerRoles{daemon: ^uint32(0)}, requestTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	callAdmin(t, f.dir, Request{Operation: ServiceStatus}, forbidden)
	if got := requestRaw(t, f.dir, accessSocket, "{\"version\":1,\"op\":\"initialize\"}\n"); got.Error != forbidden {
		t.Fatalf("adapter attempted administrator operation: %+v", got)
	}
	callAccess(t, f.dir, Admit, "alice", "desktop-a", "locked")
	if err := f.service.Recover(); err != nil {
		t.Fatal(err)
	}
	for _, record := range [][2]string{{"alice", "desktop-a"}, {"bob", "desktop-b"}, {"carol", "desktop-a"}} {
		if _, err := f.service.IssueSimulated(record[0], record[1], 0); err != nil {
			t.Fatal(err)
		}
	}
	client := WatchdogClient{Directory: f.dir, ServerUID: uid}
	if _, err := client.RequestLease(context.Background(), lease.Request{
		Scope: lease.Scope{Member: "alice", Resource: "desktop-a", Day: testDay}, Nonce: lease.NewToken(),
	}); !errors.Is(err, lease.ErrDenied) {
		t.Fatalf("adapter peer could request a watchdog lease: %v", err)
	}
	callAccess(t, f.dir, Redeem, "bob", "desktop-b", forbidden)
	callAccess(t, f.dir, Redeem, "alice", "unknown", forbidden)
	mismatch := callAccess(t, f.dir, Admit, "bob", "desktop-a", "")
	if mismatch.Admitted == nil || *mismatch.Admitted {
		t.Fatalf("admitted wrong member/resource pair: %+v", mismatch)
	}
	active := callAccess(t, f.dir, Redeem, "alice", "desktop-a", "")
	if active.Session == nil || active.Session.State != lifecycle.SessionActive || active.Session.RemainingNS <= 0 {
		t.Fatalf("redemption = %+v", active)
	}
	admission := callAccess(t, f.dir, Admit, "alice", "desktop-a", "")
	if admission.Admitted == nil || !*admission.Admitted {
		t.Fatalf("admission = %+v", admission)
	}
	again := callAccess(t, f.dir, SessionStatus, "alice", "desktop-a", "")
	if *active.Session != *again.Session {
		t.Fatalf("status changed original deadline: %+v", again.Session)
	}
	if gone := callAccess(t, f.dir, Terminate, "alice", "desktop-a", ""); gone.Session == nil || gone.Session.State != lifecycle.SessionForfeited {
		t.Fatalf("voluntary termination = %+v", gone)
	}
	callAccess(t, f.dir, Redeem, "carol", "desktop-a", "")
	if err := s.Shutdown(context.Background()); !errors.Is(err, lifecycle.ErrQuiescence) {
		t.Fatalf("shutdown certified workload quiescence after publishing: %v", err)
	}
	locked, err := lifecycle.OpenServiceWithClock(f.path, f.policy, stableClock{}, false)
	if locked == nil || !errors.Is(err, lifecycle.ErrServiceLocked) {
		t.Fatalf("opened after unsafe IPC publication: %v", err)
	}
	recovered := start(t, fixture{locked, f.path, f.dir, f.policy}, uid, requestTimeout)
	if status := locked.Diagnostics(); status.Marker != "FAULTED" {
		t.Fatalf("unsafe publication did not persist FAULTED: %+v", status)
	}
	if result := requestRaw(t, f.dir, accessSocket, "{\"version\":1,\"op\":\"recover\"}\n"); result.OK || result.Error != forbidden {
		t.Fatalf("access peer could reach trusted recovery: %+v", result)
	}
	callAdmin(t, f.dir, Request{Operation: Recover}, "")
	if _, err := locked.IssueSimulated("carol", "desktop-b", 0); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("recovery reset consumed daily eligibility: %v", err)
	}
	if _, err := locked.AdapterSession(uid, Request{Member: "carol", Resource: "desktop-a", Day: testDay}.grantID(), lifecycle.AdapterRedeem); !errors.Is(err, lifecycle.ErrDenied) {
		t.Fatalf("recovery revived a forfeited reward: %v", err)
	}
	if _, err := locked.AdapterSession(second, Request{Member: "bob", Resource: "desktop-b", Day: testDay}.grantID(), lifecycle.AdapterRedeem); err != nil {
		t.Fatalf("recovery discarded unredeemed eligibility: %v", err)
	}
	if err := recovered.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestProductionIPCRejectsDaemonAsAdapter(t *testing.T) {
	f := setup(t)
	s, err := Listen(f.service, f.dir, uint32(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown(context.Background())
	callAccess(t, f.dir, Admit, "alice", "desktop", forbidden)
}

func TestWireStrictSchemaAndBounds(t *testing.T) {
	f := setup(t)
	start(t, f, uint32(os.Geteuid()), requestTimeout)
	for _, tt := range []struct{ name, raw, want string }{
		{"unknown version", `{"version":2,"op":"service_status"}`, unsupportedVersion},
		{"unknown op", `{"version":1,"op":"debug"}`, unknownOperation},
		{"trailing object", `{"version":1,"op":"service_status"} {}`, invalidRequest},
		{"duplicate", `{"version":1,"op":"service_status","\u006fp":"initialize"}`, invalidRequest},
		{"case alias", `{"Version":1,"op":"service_status"}`, invalidRequest},
		{"claimed identity", `{"version":1,"op":"initialize","actor_uid":0}`, invalidRequest},
		{"client timestamp", `{"version":1,"op":"issue_simulated","member":"a","resource":"res","now":1}`, invalidRequest},
		{"missing fields", `{"version":1,"op":"issue_simulated","member":"a"}`, invalidRequest},
		{"null field", `{"version":1,"op":"enroll_resource","resource":"a","adapter_uid":null,"watchdog_uid":5}`, invalidRequest},
		{"float field", `{"version":1,"op":"enroll_resource","resource":"a","adapter_uid":1.1,"watchdog_uid":5}`, invalidRequest},
		{"negative UID", `{"version":1,"op":"enroll_resource","resource":"a","adapter_uid":-1,"watchdog_uid":5}`, invalidRequest},
		{"root UID", `{"version":1,"op":"enroll_resource","resource":"a","adapter_uid":0,"watchdog_uid":5}`, invalidRequest},
		{"shared UID", `{"version":1,"op":"enroll_resource","resource":"a","adapter_uid":5,"watchdog_uid":5}`, invalidRequest},
		{"overflow UID", `{"version":1,"op":"enroll_resource","resource":"a","adapter_uid":4294967296,"watchdog_uid":5}`, invalidRequest},
		{"malformed date", `{"version":1,"op":"revoke_session","member":"a","resource":"r","day":"2025-02-29"}`, invalidRequest},
		{"invalid member", `{"version":1,"op":"issue_simulated","member":"a\u0000","resource":"r"}`, invalidRequest},
		{"unknown field", `{"version":1,"op":"service_status","x":[]}`, invalidRequest},
		{"invalid UTF8", "{\"version\":1,\"op\":\"" + string([]byte{255}) + "\"}", invalidRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := requestRaw(t, f.dir, adminSocket, tt.raw+"\n"); got.Error != tt.want || got.OK {
				t.Fatalf("invalid wire result = %+v; want %s", got, tt.want)
			}
		})
	}
	if got := requestRaw(t, f.dir, adminSocket, strings.Repeat(" ", MaxFrameBytes)); got.Error != tooLarge {
		t.Fatalf("oversized request = %+v", got)
	}
	max := "{\"version\":1,\"op\":\"service_status\"}"
	if got := requestRaw(t, f.dir, adminSocket, max+strings.Repeat(" ", MaxFrameBytes-len(max)-1)+"\n"); !got.OK {
		t.Fatalf("maximum legitimate frame = %+v", got)
	}
	if _, err := unixwire.EncodeFrame(Response{Error: strings.Repeat("x", MaxFrameBytes)}); !errors.Is(err, unixwire.ErrFrameTooLarge) {
		t.Fatalf("oversized response = %v", err)
	}
	for _, bad := range []string{
		`{"version":2,"ok":true}`, `{"version":1,"ok":true,"OK":true}`,
		`{"version":1,"ok":false,"error":"forbidden","admitted":true}`,
	} {
		if _, err := parseResponse([]byte(bad)); err == nil {
			t.Errorf("accepted invalid response %s", bad)
		}
	}
}

func TestIPCConnectionCapDeadlineAndConcurrentShutdown(t *testing.T) {
	f := setup(t)
	s := start(t, f, uint32(os.Geteuid()), 350*time.Millisecond)
	var stalled []net.Conn
	for range adminConnections {
		stalled = append(stalled, dialTest(t, f.dir, adminSocket))
	}
	for _, conn := range stalled {
		defer conn.Close()
	}
	waitForConnections(t, s, adminConnections)
	surplus := dialTest(t, f.dir, adminSocket)
	defer surplus.Close()
	if _, err := unixwire.ReadFrame(surplus); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("surplus connection was not closed promptly: %v", err)
	}
	for _, conn := range stalled {
		if _, err := unixwire.ReadFrame(conn); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("slow request did not reach server deadline: %v", err)
		}
	}
	waitForConnections(t, s, 0)
	callAdmin(t, f.dir, Request{Operation: Initialize}, "")

	// Hold the dispatch slot until the request's deadline expires. A timed
	// out queued request must not mutate state after the slot becomes free.
	s.request <- struct{}{}
	queued := dialTest(t, f.dir, adminSocket)
	defer queued.Close()
	a, w := nextUID(uint32(os.Geteuid())), nextUID(nextUID(uint32(os.Geteuid())))
	if _, err := fmt.Fprintf(queued, "{\"version\":1,\"op\":\"enroll_resource\",\"resource\":\"too-late\",\"adapter_uid\":%d,\"watchdog_uid\":%d}\n", a, w); err != nil {
		t.Fatal(err)
	}
	_, err := unixwire.ReadFrame(queued)
	<-s.request
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("queued request did not expire at server: %v", err)
	}
	callAdmin(t, f.dir, Request{Operation: InspectResource, Resource: "too-late"}, "denied")

	// Concurrent clients can obtain state or a transport error as shutdown
	// closes the endpoints. Only the single shutdown owner certifies CLEAN.
	var wg sync.WaitGroup
	begin := make(chan struct{})
	for range 24 {
		wg.Go(func() {
			<-begin
			result, err := AdminRequest(context.Background(), f.dir, uint32(os.Geteuid()), Request{Version: 1, Operation: ServiceStatus})
			if err == nil && (!result.OK || result.Service == nil) {
				t.Errorf("unexpected concurrent status: %+v", result)
			}
		})
	}
	close(begin)
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if got := f.service.State(); got != lifecycle.ServiceDraining {
		t.Fatalf("shutdown state = %s", got)
	}
	if _, err := f.service.IssueSimulated("alice", "desktop", 0); !errors.Is(err, lifecycle.ErrServiceLocked) {
		t.Fatalf("authorized during draining: %v", err)
	}
}

func waitForConnections(t *testing.T, s *Server, want int) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		s.mu.Lock()
		got := len(s.connections)
		s.mu.Unlock()
		if got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("connection count did not reach %d", want)
}

func TestIPCPreservesUnexpectedPathsAndReclaimsStaleSockets(t *testing.T) {
	f := setup(t)
	path := filepath.Join(f.dir, adminSocket)
	if err := os.Symlink("unrelated", path); err != nil {
		t.Fatal(err)
	}
	if s, err := Listen(f.service, f.dir, uint32(os.Getegid())); s != nil || err == nil {
		t.Fatalf("unsafe path was accepted: %p, %v", s, err)
	}
	if dest, err := os.Readlink(path); err != nil || dest != "unrelated" {
		t.Fatalf("unexpected path was changed: %q, %v", dest, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	defer stale.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := Listen(f.service, f.dir, uint32(os.Getegid())); s != nil || err == nil {
		t.Fatalf("live foreign listener was replaced: %p, %v", s, err)
	}
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.dir, 0770); err != nil {
		t.Fatal(err)
	}
	if s, err := Listen(f.service, f.dir, uint32(os.Getegid())); s != nil || err == nil {
		t.Fatalf("group-writable runtime directory accepted: %p, %v", s, err)
	}
	if err := os.Chmod(f.dir, 0750); err != nil {
		t.Fatal(err)
	}
	start(t, f, uint32(os.Geteuid()), requestTimeout)
	callAdmin(t, f.dir, Request{Operation: ServiceStatus}, "")
	if _, err := AdminRequest(context.Background(), f.dir, nextUID(uint32(os.Geteuid())), Request{
		Version: 1, Operation: ServiceStatus,
	}); err == nil {
		t.Fatal("administrator utility accepted an unexpected daemon UID")
	}
}
