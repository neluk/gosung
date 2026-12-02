package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/unixwire"
)

const (
	adminConnections  = 8
	accessConnections = 16
)

// Server owns publication and draining for a Service. Once listening, close
// the Service through Shutdown so publication stops before CLEAN is considered.
type Server struct {
	service *lifecycle.Service
	dir     *os.File
	admin   *socket
	access  *socket
	roles   peerRoles
	timeout time.Duration
	timing  lease.Timing
	managed ManagedWorkload

	mu          sync.Mutex
	stopping    bool
	connections map[*net.UnixConn]struct{}
	wg          sync.WaitGroup
	request     chan struct{}
	published   atomic.Bool
	listenErr   chan error
	once        sync.Once
	done        chan struct{}
	shutdownErr error
}

// Listen uses root credentials for administration and registry-bound non-root
// UIDs for access. The runtime directory must already be provisioned.
func Listen(service *lifecycle.Service, directory string, accessGID uint32) (*Server, error) {
	return ListenWithTiming(service, directory, accessGID, lease.DefaultTiming())
}

func ListenWithTiming(service *lifecycle.Service, directory string, accessGID uint32, timing lease.Timing) (*Server, error) {
	return ListenManaged(service, directory, accessGID, timing, nil)
}

func ListenManaged(service *lifecycle.Service, directory string, accessGID uint32, timing lease.Timing,
	managed ManagedWorkload,
) (*Server, error) {
	return listenWithWorkload(service, directory, accessGID, peerRoles{daemon: uint32(os.Geteuid())}, requestTimeout, timing, managed)
}

func listen(service *lifecycle.Service, directory string, gid uint32, roles peerRoles, timeout time.Duration) (*Server, error) {
	return listenConfigured(service, directory, gid, roles, timeout, lease.DefaultTiming())
}

func listenConfigured(service *lifecycle.Service, directory string, gid uint32, roles peerRoles, timeout time.Duration, timing lease.Timing) (*Server, error) {
	return listenWithWorkload(service, directory, gid, roles, timeout, timing, nil)
}

func listenWithWorkload(service *lifecycle.Service, directory string, gid uint32, roles peerRoles, timeout time.Duration, timing lease.Timing, managed ManagedWorkload) (*Server, error) {
	if service == nil || directory == "" || gid == ^uint32(0) || !timing.Valid() {
		return nil, errors.New("invalid IPC configuration")
	}
	dir, err := filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	lock, err := lockDirectory(dir, gid)
	if err != nil {
		return nil, err
	}
	adminListener, err := bindSocket(dir, adminSocket, 0600, uint32(os.Getegid()))
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("create administrator socket: %w", err)
	}
	accessListener, err := bindSocket(dir, accessSocket, 0660, gid)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("create access socket: %w", err), adminListener.close(), lock.Close())
	}
	server := &Server{
		service: service, dir: lock, admin: adminListener, access: accessListener, roles: roles, timeout: timeout, timing: timing, managed: managed,
		connections: make(map[*net.UnixConn]struct{}), request: make(chan struct{}, 1),
		listenErr: make(chan error, 2), done: make(chan struct{}),
	}
	server.wg.Go(func() { server.accept(adminListener, admin, adminConnections) })
	server.wg.Go(func() { server.accept(accessListener, access, accessConnections) })
	return server, nil
}

// Errors reports an unexpected accept failure. The host should shut down.
func (s *Server) Errors() <-chan error { return s.listenErr }

func (s *Server) accept(listener *socket, endpoint endpoint, limit int) {
	slots := make(chan struct{}, limit)
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.listenErr <- err
			}
			return
		}
		s.mu.Lock()
		if s.stopping {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		select {
		case slots <- struct{}{}:
			s.connections[conn] = struct{}{}
			s.wg.Go(func() {
				defer func() {
					_ = conn.Close()
					s.mu.Lock()
					delete(s.connections, conn)
					s.mu.Unlock()
					<-slots
				}()
				s.serve(conn, endpoint)
			})
		default:
			_ = conn.Close()
		}
		s.mu.Unlock()
	}
}

func (s *Server) serve(conn *net.UnixConn, socket endpoint) {
	deadline := time.Now().Add(s.timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return
	}
	uid, err := unixwire.PeerUID(conn)
	if err != nil || !s.roles.permits(socket, uid) {
		writeResponse(conn, rejection(forbidden))
		return
	}
	frame, err := unixwire.ReadFrame(conn)
	if err != nil {
		switch {
		case errors.Is(err, unixwire.ErrFrameTooLarge):
			writeResponse(conn, rejection(tooLarge))
		case errors.Is(err, os.ErrDeadlineExceeded):
			writeResponse(conn, rejection(timedOut))
		default:
			writeResponse(conn, rejection(invalidRequest))
		}
		return
	}
	request, problem := parseRequest(frame, socket)
	if problem != "" {
		writeResponse(conn, rejection(problem))
		return
	}
	if request.Operation == EnrollResource &&
		(*request.AdapterUID == s.roles.daemon || *request.WatchdogUID == s.roles.daemon) {
		writeResponse(conn, rejection(invalidRequest))
		return
	}

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	select {
	case s.request <- struct{}{}:
		defer func() { <-s.request }()
	case <-ctx.Done():
		return
	}
	s.mu.Lock()
	stopping := s.stopping
	s.mu.Unlock()
	if stopping || ctx.Err() != nil {
		return
	}
	reply, authorization := s.dispatch(ctx, request, uid)
	if ctx.Err() != nil {
		return
	}
	if authorization {
		// Partial or ambiguous writes can still deliver a usable decision.
		s.published.Store(true)
	}
	writeResponse(conn, reply)
}

type peerRoles struct {
	administrator uint32
	daemon        uint32
}

func (r peerRoles) permits(socket endpoint, uid uint32) bool {
	if socket == admin {
		return uid == r.administrator
	}
	return uid != 0 && uid != r.administrator && uid != r.daemon
}

func writeResponse(conn *net.UnixConn, response Response) {
	frame, err := unixwire.EncodeFrame(response)
	if err != nil {
		frame, _ = unixwire.EncodeFrame(rejection(unavailable))
	}
	_, _ = conn.Write(frame)
}

// Shutdown closes publication and waits for the handlers before entering
// Service.DRAINING. A positive decision may outlive its socket. With no
// external enforcement verifier, publication prevents recording CLEAN.
func (s *Server) Shutdown(ctx context.Context) error {
	s.once.Do(func() { go s.shutdown(ctx) })
	select {
	case <-s.done:
		return s.shutdownErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) shutdown(ctx context.Context) {
	defer close(s.done)
	s.mu.Lock()
	s.stopping = true
	listenerErr := errors.Join(s.admin.close(), s.access.close())
	for conn := range s.connections {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	var err error
	if s.service.State() == lifecycle.ServiceReady {
		err = s.service.Shutdown(ctx, s)
	}
	s.shutdownErr = errors.Join(listenerErr, err, s.service.Close(), s.dir.Close())
}

func (s *Server) Quiesce(ctx context.Context) error {
	if s.published.Load() {
		if s.managed != nil {
			return s.managed.Quiesce(ctx)
		}
		return errors.New("an external authorization may have been published without evidence that the workload has ended")
	}
	return nil
}
