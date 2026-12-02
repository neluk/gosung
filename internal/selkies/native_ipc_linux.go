//go:build linux && amd64 && cgo

package selkies

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"path/filepath"
	"sync"
	"time"

	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/unixwire"
)

const supervisorSocket = "chrome.sock"
const supervisorRequestTimeout = 9 * time.Second

type NativeClient struct{ Directory string }

var _ ipc.ManagedWorkload = NativeClient{}
var _ lifecycle.InterruptionVerifier = NativeClient{}

type nativeRequest struct {
	Version  int                           `json:"version"`
	Op       string                        `json:"op"`
	Binding  *lifecycle.WorkloadBinding    `json:"binding,omitempty"`
	Previous *lifecycle.InterruptedService `json:"previous,omitempty"`
	Lease    *lease.Request                `json:"lease,omitempty"`
	UID      *uint32                       `json:"uid,omitempty"`
	Scope    *lease.Scope                  `json:"scope,omitempty"`
}

type nativeReply struct {
	Version int                 `json:"version"`
	OK      bool                `json:"ok"`
	Status  *ipc.WorkloadStatus `json:"status,omitempty"`
}

func (c NativeClient) Launch(ctx context.Context, b lifecycle.WorkloadBinding) (ipc.WorkloadStatus, error) {
	reply, err := c.exchange(ctx, nativeRequest{Op: "launch", Binding: &b})
	if err != nil {
		return ipc.WorkloadStatus{}, err
	}
	return *reply.Status, nil
}

func (c NativeClient) CheckLease(ctx context.Context, uid uint32, req lease.Request) error {
	_, err := c.exchange(ctx, nativeRequest{Op: "lease", UID: &uid, Lease: &req})
	return err
}

func (c NativeClient) VerifyQuiescence(ctx context.Context, previous lifecycle.InterruptedService) error {
	_, err := c.exchange(ctx, nativeRequest{Op: "verify", Previous: &previous})
	return err
}

func (c NativeClient) Revoke(ctx context.Context, scope lease.Scope) error {
	_, err := c.exchange(ctx, nativeRequest{Op: "revoke", Scope: &scope})
	return err
}

func (c NativeClient) Quiesce(ctx context.Context) error {
	_, err := c.exchange(ctx, nativeRequest{Op: "shutdown"})
	return err
}

func (c NativeClient) exchange(ctx context.Context, req nativeRequest) (nativeReply, error) {
	if !filepath.IsAbs(c.Directory) || filepath.Clean(c.Directory) != c.Directory {
		return nativeReply{}, unixwire.ErrInvalid
	}
	req.Version = unixwire.Version
	data, err := unixwire.ExchangeWithin(ctx, c.Directory, supervisorSocket, 0660, 0, req, supervisorRequestTimeout)
	if err != nil {
		return nativeReply{}, err
	}
	var r nativeReply
	if !canonicalNative(data, &r) || r.Version != unixwire.Version {
		return nativeReply{}, unixwire.ErrInvalid
	}
	if !r.OK {
		return nativeReply{}, lifecycle.ErrDenied
	}
	if req.Op == "launch" {
		if r.Status == nil || !lease.ValidToken(r.Status.RunID) {
			return nativeReply{}, unixwire.ErrInvalid
		}
	} else if r.Status != nil {
		return nativeReply{}, unixwire.ErrInvalid
	}
	return r, nil
}

// The wire is private and both ends use the same canonical encoding. This
// also rejects duplicated, unknown, case-folded and misplaced keys.
func canonicalNative(data []byte, value any) bool {
	if err := json.Unmarshal(data, value); err != nil {
		return false
	}
	encoded, err := unixwire.EncodeFrame(value)
	return err == nil && bytes.Equal(data, encoded)
}

func (s *nativeSupervisor) dispatch(ctx context.Context, request nativeRequest) (r nativeReply, err error) {
	r.Version = unixwire.Version
	if request.Version != r.Version {
		return r, unixwire.ErrInvalid
	}
	if (request.Op == "revoke") != (request.Scope != nil) {
		return r, unixwire.ErrInvalid
	}
	switch request.Op {
	case "launch":
		if request.Binding == nil || request.Previous != nil || request.Lease != nil || request.UID != nil {
			return r, unixwire.ErrInvalid
		}
		result, err := s.launch(ctx, *request.Binding)
		if err != nil {
			return r, err
		}
		r.Status = &result
	case "lease":
		if request.Binding != nil || request.Previous != nil || request.Lease == nil || request.UID == nil {
			return r, unixwire.ErrInvalid
		}
		if err := s.checkLease(*request.UID, *request.Lease); err != nil {
			return r, err
		}
	case "revoke":
		if request.Binding != nil || request.Previous != nil || request.Lease != nil || request.UID != nil || !request.Scope.Valid() {
			return r, unixwire.ErrInvalid
		}
		s.revoke(*request.Scope)
	case "verify", "shutdown":
		if request.Binding != nil || (request.Op == "verify") != (request.Previous != nil) ||
			request.Lease != nil || request.UID != nil {
			return r, unixwire.ErrInvalid
		}
		if err := s.verify(ctx, request.Previous); err != nil {
			return r, err
		}
	default:
		return r, unixwire.ErrInvalid
	}
	r.OK = true
	return r, nil
}

func (s *nativeSupervisor) serve(ctx context.Context, listener ipc.ProtectedListener) error {
	var children sync.WaitGroup
	defer children.Wait()
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			children.Go(func() {
				defer func() { <-slots }()
				s.handle(ctx, conn)
			})
		default:
			conn.Close()
		}
	}
}

func (s *nativeSupervisor) handle(parent context.Context, conn *net.UnixConn) {
	defer conn.Close()
	uid, err := unixwire.PeerUID(conn)
	if err != nil || uid != s.cfg.GosungUID {
		return
	}
	ctx, cancel := context.WithDeadline(parent, time.Now().Add(supervisorRequestTimeout-250*time.Millisecond))
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var r nativeReply
	r.Version = unixwire.Version
	data, err := unixwire.ReadFrame(conn)
	var request nativeRequest
	if err == nil && canonicalNative(data, &request) {
		r, err = s.dispatch(ctx, request)
		if err != nil && (request.Op == "launch" || request.Op == "verify" || request.Op == "shutdown") {
			log.Printf("Chrome supervisor %s: %v", request.Op, err)
		}
	}
	if frame, err := unixwire.EncodeFrame(r); err == nil {
		_, _ = conn.Write(frame)
	}
}
