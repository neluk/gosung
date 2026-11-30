//go:build linux && cgo

package selkies

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gosung/internal/ipc"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayRequiresAuthenticationAdmissionAndLiveGate(t *testing.T) {
	g := newGateway("member", "secret", "127.0.0.1:43210", nil)
	var active, admitted, expireDuringAdmit bool
	var requests, starts, forwards int
	g.allowed = func() bool { return active }
	g.request = func(_ context.Context, op ipc.Operation) bool {
		requests++
		if expireDuringAdmit && op == ipc.Admit {
			active = false
		}
		return admitted
	}
	g.begin = func() error {
		starts++
		return nil
	}
	g.proxy.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		forwards++
		if r.URL.Host != "127.0.0.1:3000" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("X-Gosung-Redeem") != "" || r.Header.Get("X-Forwarded-For") == "fake" {
			t.Error("unsafe upstream request")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("chrome"))}, nil
	})
	request := func(method, path, member, password, origin string) int {
		r := httptest.NewRequest(method, "https://"+g.authority+path, nil)
		r.URL.Scheme, r.URL.Host = "", ""
		r.SetBasicAuth(member, password)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Gosung-Redeem", "1")
		r.Header.Set("X-Forwarded-For", "fake")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
	if got := request("GET", "/", "other", "secret", ""); got != 401 || requests != 0 {
		t.Fatalf("foreign identity: HTTP %d, %d requests", got, requests)
	}
	if got := request("POST", redeemPath, "member", "secret", "https://other.test"); got != 403 || starts != 0 || requests != 0 {
		t.Fatalf("cross-origin redemption: HTTP %d, %d starts, %d requests", got, starts, requests)
	}
	if got := request("GET", "/", "member", "secret", ""); got != 403 || requests != 0 {
		t.Fatalf("no lease: HTTP %d, %d requests", got, requests)
	}
	if got := request("POST", redeemPath, "member", "secret", ""); got != 403 || starts != 0 {
		t.Fatalf("no eligibility: HTTP %d, %d starts", got, starts)
	}
	admitted = true
	if got := request("POST", redeemPath, "member", "secret", ""); got != 204 || starts != 1 {
		t.Fatalf("redemption: HTTP %d, %d starts", got, starts)
	}
	active, admitted = true, false
	if got := request("GET", "/", "member", "secret", ""); got != 403 || forwards != 0 {
		t.Fatalf("no admission: HTTP %d, %d forwards", got, forwards)
	}
	active, admitted, expireDuringAdmit = true, true, true
	if got := request("GET", "/", "member", "secret", ""); got != 403 || forwards != 0 {
		t.Fatalf("lease expired during admission: HTTP %d, %d forwards", got, forwards)
	}
	active, expireDuringAdmit = true, false
	if got := request("GET", "/", "member", "secret", ""); got != 200 || forwards != 1 {
		t.Fatalf("live authenticated request: HTTP %d, %d forwards", got, forwards)
	}
}

type singleListener struct{ net.Conn }

func (s singleListener) Accept() (net.Conn, error) { return s.Conn, nil }
func (s singleListener) Addr() net.Addr            { return s.Conn.LocalAddr() }

func TestTrackedListenerClosesUpgradedConnections(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	l := &trackedListener{Listener: singleListener{server}, live: make(map[*trackedConn]struct{})}
	// A hijacked connection no longer belongs to net/http. It stays in the
	// resource boundary's tracker until terminal revocation.
	socket, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = l.Close()
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("revoked connection still usable: %v", err)
	}
}

func TestGroupPathRejectsUnscopedContainer(t *testing.T) {
	valid := strings.Repeat("a", 32)
	id := strings.Repeat("b", 64)
	if got, err := groupPath(valid, id); err != nil || got != "/sys/fs/cgroup/gosungchrome"+valid+".slice/docker-"+id+".scope" {
		t.Fatalf("group path = %q, error = %v", got, err)
	}
	for _, bad := range []string{"../system", "system.slice", "", strings.Repeat("a", 31) + "/"} {
		if _, err := groupPath(bad, id); err == nil {
			t.Fatalf("accepted invalid owner %q", bad)
		}
	}
	if _, err := groupPath(valid, "fd22"); err == nil {
		t.Fatal("accepted a shortened Docker ID")
	}
}
