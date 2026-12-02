package ipc

import (
	"context"
	"errors"
	"time"

	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/policy"
)

func (s *Server) dispatch(ctx context.Context, request Request, uid uint32) (Response, bool) {
	switch request.Operation {
	case LaunchWorkload:
		if s.managed == nil {
			return rejection(unavailable), false
		}
		binding, err := s.service.BindWorkload(request.leaseRequest().Scope)
		if err != nil {
			return rejection(classify(err)), false
		}
		// A lost response can leave a durable launch in flight.
		s.published.Store(true)
		status, err := s.managed.Launch(ctx, binding)
		if err != nil {
			return rejection(classify(err)), true
		}
		return Response{Version: Version, OK: true, Workload: &status}, true
	case BoundLease:
		if s.managed == nil {
			return rejection(forbidden), false
		}
		req := request.leaseRequest()
		if err := s.managed.CheckLease(ctx, uid, req); err != nil {
			return rejection(classify(err)), false
		}
		grant, err := s.service.WatchdogLease(uid, req, s.timing)
		if err != nil {
			return rejection(classify(err)), false
		}
		return Response{Version: Version, OK: true, Lease: &grant}, true
	case RevokeSession, Terminate:
		reply, published := dispatch(s.service, request, uid, s.timing)
		if s.managed != nil && reply.OK {
			// The policy revocation has committed. Delivery is best effort;
			// the watchdog expires or learns the denial independently.
			revokeCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
			defer cancel()
			_ = s.managed.Revoke(revokeCtx, request.leaseRequest().Scope)
		}
		return reply, published
	case AcquireLease, RenewLease, Admit:
		if s.managed != nil {
			return rejection(forbidden), false
		}
	}
	return dispatch(s.service, request, uid, s.timing)
}

func dispatch(service *lifecycle.Service, request Request, uid uint32, timing lease.Timing) (Response, bool) {
	reply := Response{Version: Version, OK: true}
	var err error
	var published bool
	switch request.Operation {
	case ServiceStatus:
		status := service.Diagnostics()
		reply.Service = &status
	case Initialize:
		err = service.InitializeBy(uid)
	case Recover:
		err = service.RecoverBy(uid)
	case IssueSimulated:
		var id lifecycle.GrantID
		id, err = service.IssueSimulated(request.Member, request.Resource, uid)
		reply.Grant = toGrant(id)
	case EnrollResource:
		resource := lifecycle.Resource{ID: request.Resource, AdapterUID: *request.AdapterUID, WatchdogUID: *request.WatchdogUID}
		err = service.EnrollResource(resource, uid)
		reply.Resource = &resource
	case InspectResource:
		var resource lifecycle.Resource
		resource, err = service.InspectResource(request.Resource)
		reply.Resource = &resource
	case RevokeSession:
		var status lifecycle.Status
		status, err = service.RevokeBy(request.grantID(), uid)
		reply.Session = toSession(status)
	case AcquireLease, RenewLease:
		var grant lease.Grant
		grant, err = service.WatchdogLease(uid, request.leaseRequest(), timing)
		reply.Lease = &grant
		published = err == nil
	case Redeem, Admit, SessionStatus, Terminate:
		operation := lifecycle.AdapterStatus
		if request.Operation == Redeem {
			operation = lifecycle.AdapterRedeem
		}
		if request.Operation == Terminate {
			operation = lifecycle.AdapterTerminate
		}
		var status lifecycle.Status
		status, err = service.AdapterSession(uid, request.grantID(), operation)
		if request.Operation == Admit && errors.Is(err, lifecycle.ErrDenied) {
			err = nil
		}
		published = err == nil && status.Session == lifecycle.SessionActive
		if request.Operation == Admit {
			reply.Admitted = &published
		} else {
			reply.Session = toSession(status)
		}
	default:
		return rejection(unknownOperation), false
	}
	if err != nil {
		return rejection(classify(err)), false
	}
	return reply, published
}

func rejection(code string) Response {
	return Response{Version: Version, Error: code}
}

func classify(err error) string {
	switch {
	case errors.Is(err, lifecycle.ErrStorage), errors.Is(err, lifecycle.ErrServiceOwnership):
		return unavailable
	case errors.Is(err, lifecycle.ErrServiceLocked), errors.Is(err, lifecycle.ErrClockFault),
		errors.Is(err, lifecycle.ErrClockObservation), errors.Is(err, lifecycle.ErrClockUninitialized):
		return "locked"
	case errors.Is(err, lifecycle.ErrAdapterDenied):
		return forbidden
	case errors.Is(err, lifecycle.ErrResourceConflict):
		return "conflict"
	case errors.Is(err, lifecycle.ErrInvalidInput):
		return invalidRequest
	case errors.Is(err, lifecycle.ErrDenied), errors.Is(err, policy.ErrCutoffReached):
		return "denied"
	default:
		return unavailable
	}
}
