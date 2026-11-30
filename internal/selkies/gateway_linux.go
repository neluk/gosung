//go:build linux && cgo

package selkies

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"syscall"
	"time"

	"gosung/internal/ipc"
)

const redeemPath = "/_gosung/redeem"

type gateway struct {
	member    string
	secret    [sha256.Size]byte
	authority string
	request   func(context.Context, ipc.Operation) bool
	begin     func() error
	allowed   func() bool
	proxy     *httputil.ReverseProxy
}

func newGateway(member, password, authority string, dial func(context.Context, string, string) (net.Conn, error)) *gateway {
	target := &url.URL{Scheme: "http", Host: "127.0.0.1:3000"}
	return &gateway{
		member: member, secret: sha256.Sum256([]byte(password)), authority: authority,
		proxy: &httputil.ReverseProxy{
			Transport: &http.Transport{
				DialContext: dial, DisableKeepAlives: true, ResponseHeaderTimeout: 5 * time.Second,
				MaxConnsPerHost: 32, MaxResponseHeaderBytes: 64 << 10,
			},
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(target)
				r.Out.Host = authority
				r.SetXForwarded()
				r.Out.Header.Del("Authorization")
				r.Out.Header.Del("X-Gosung-Redeem")
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
				http.Error(w, "Chrome is unavailable", http.StatusServiceUnavailable)
			},
		},
	}
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Host != g.authority || r.URL.IsAbs() || r.Method == http.MethodConnect ||
		r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+g.authority {
		http.Error(w, "request denied", http.StatusForbidden)
		return
	}
	member, password, ok := r.BasicAuth()
	supplied := sha256.Sum256([]byte(password))
	if !ok || member != g.member || subtle.ConstantTimeCompare(supplied[:], g.secret[:]) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="Gosung Chrome", charset="UTF-8"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 750*time.Millisecond)
	defer cancel()
	if r.URL.Path == redeemPath {
		if r.Method != http.MethodPost || r.Header.Get("X-Gosung-Redeem") != "1" || r.ContentLength != 0 {
			http.Error(w, "invalid redemption request", http.StatusBadRequest)
			return
		}
		if !g.request(ctx, ipc.Redeem) {
			http.Error(w, "redemption denied", http.StatusForbidden)
			return
		}
		if err := g.begin(); err != nil {
			http.Error(w, "watchdog unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !g.allowed() || !g.request(ctx, ipc.Admit) || !g.allowed() {
		http.Error(w, "authorization denied", http.StatusForbidden)
		return
	}
	g.proxy.ServeHTTP(w, r)
}

// trackedListener owns all accepted connections, including hijacked WebSockets.
// net/http's shutdown alone does not close upgraded connections.
type trackedListener struct {
	net.Listener
	mu     sync.Mutex
	live   map[*trackedConn]struct{}
	closed bool
}

type trackedConn struct {
	net.Conn
	owner *trackedListener
}

func (l *trackedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			conn.Close()
			return nil, net.ErrClosed
		}
		if len(l.live) < 32 {
			item := &trackedConn{Conn: conn, owner: l}
			l.live[item] = struct{}{}
			l.mu.Unlock()
			return item, nil
		}
		l.mu.Unlock()
		conn.Close()
	}
}

func (c *trackedConn) Close() error {
	c.owner.mu.Lock()
	delete(c.owner.live, c)
	c.owner.mu.Unlock()
	return c.Conn.Close()
}

func (l *trackedListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for conn := range l.live {
		_ = conn.Conn.Close()
	}
	clear(l.live)
	return l.Listener.Close()
}

// release consumes the only launch token before writing it, so restarting the
// container cannot activate the browser again. The FIFO and parent directory
// are provisioned in the private root-owned run directory.
func release(path string) error {
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var info syscall.Stat_t
	if syscall.Fstat(fd, &info) != nil || info.Mode != syscall.S_IFIFO|0600 || info.Uid != 0 {
		return errors.New("invalid one-shot launch channel")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if n, err := syscall.Write(fd, []byte("launch\n")); err != nil || n != len("launch\n") {
		return fmt.Errorf("launch channel write failed: %d bytes, %v", n, err)
	}
	return nil
}
