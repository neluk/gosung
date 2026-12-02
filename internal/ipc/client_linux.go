package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"gosung/internal/lease"
	"gosung/internal/leaseipc"
	"gosung/internal/lifecycle"
	"gosung/internal/unixwire"
)

// AdminRequest verifies the daemon's UID before sending an operation.
func AdminRequest(ctx context.Context, directory string, serverUID uint32, request Request) (Response, error) {
	frame, err := unixwire.EncodeFrame(request)
	if err != nil {
		return Response{}, err
	}
	if _, problem := parseRequest(frame, admin); problem != "" {
		return Response{}, fmt.Errorf("invalid administrator request (%s)", problem)
	}
	reply, err := unixwire.Exchange(ctx, directory, adminSocket, 0600, serverUID, request)
	if err != nil {
		return Response{}, err
	}
	result, err := parseResponse(reply)
	if err == nil && result.OK && !result.matchesAdminOperation(request.Operation) {
		return Response{}, errors.New("administrator response does not match the request")
	}
	return result, err
}

// AdapterRequest authenticates the daemon and sends a single resource-scoped
// operation under the caller's enrolled Linux identity.
func AdapterRequest(ctx context.Context, directory string, serverUID uint32, operation Operation, scope lease.Scope) (Response, error) {
	if operation != Redeem && operation != Admit {
		return Response{}, errors.New("unsupported adapter client operation")
	}
	request := Request{Version: Version, Operation: operation, Member: scope.Member, Resource: scope.Resource, Day: scope.Day}
	frame, err := unixwire.EncodeFrame(request)
	if err != nil {
		return Response{}, err
	}
	if _, problem := parseRequest(frame, access); problem != "" {
		return Response{}, fmt.Errorf("invalid adapter request (%s)", problem)
	}
	reply, err := unixwire.Exchange(ctx, directory, accessSocket, 0660, serverUID, request)
	if err != nil {
		return Response{}, err
	}
	response, err := parseResponse(reply)
	if err != nil || !response.OK {
		return response, err
	}
	if operation == Admit && response.Admitted != nil ||
		operation == Redeem && response.Session != nil && response.Session.State == lifecycle.SessionActive {
		return response, nil
	}
	return Response{}, errors.New("invalid adapter authorization response")
}

type WatchdogClient = leaseipc.Client

func parseResponse(frame []byte) (Response, error) {
	var result Response
	fields, ok := unixwire.Object(frame)
	if !ok || json.Unmarshal(fields["version"], &result.Version) != nil || result.Version != Version ||
		json.Unmarshal(fields["ok"], &result.OK) != nil {
		return Response{}, errors.New("invalid IPC response envelope")
	}
	payloads := 0
	for key, field := range fields {
		switch key {
		case "version", "ok", "error":
			continue
		case "service":
			serviceFields, ok := unixwire.Object(field)
			if !ok || !unixwire.MatchesFields(serviceFields, []string{"state", "marker", "storage_healthy"}, "clock") {
				return Response{}, errors.New("invalid service status")
			}
			if value, exists := serviceFields["clock"]; exists &&
				!unixwire.MatchesObject(value, []string{"initialized", "locked", "pending"}, "fault_reason") {
				return Response{}, errors.New("invalid clock status")
			}
		case "resource":
			if !unixwire.MatchesObject(field, []string{"id", "adapter_uid", "watchdog_uid"}) {
				return Response{}, errors.New("invalid resource response")
			}
		case "grant":
			if !unixwire.MatchesObject(field, []string{"member", "resource", "day"}) {
				return Response{}, errors.New("invalid grant response")
			}
		case "session":
			if !unixwire.MatchesObject(field, []string{"grant", "state", "remaining_ns"}, "redeemed_at", "deadline") {
				return Response{}, errors.New("invalid session response")
			}
		case "workload":
			var status WorkloadStatus
			if !unixwire.MatchesObject(field, []string{"run_id", "created"}) ||
				json.Unmarshal(field, &status) != nil || !lease.ValidToken(status.RunID) {
				return Response{}, errors.New("invalid managed workload status")
			}
		case "admitted":
		case "lease":
			if _, err := leaseipc.ParseGrant(field); err != nil {
				return Response{}, err
			}
		default:
			return Response{}, errors.New("unknown IPC response field")
		}
		payloads++
	}
	if err := json.Unmarshal(frame, &result); err != nil || payloads > 1 ||
		(result.OK && fields["error"] != nil) || (!result.OK && (result.Error == "" || len(fields) != 3)) {
		return Response{}, errors.New("invalid IPC response")
	}
	return result, nil
}

func (r Response) matchesAdminOperation(operation Operation) bool {
	switch operation {
	case ServiceStatus:
		return r.Service != nil
	case EnrollResource, InspectResource:
		return r.Resource != nil
	case IssueSimulated:
		return r.Grant != nil
	case RevokeSession:
		return r.Session != nil
	case LaunchWorkload:
		return r.Workload != nil
	case Initialize, Recover:
		return r.Service == nil && r.Resource == nil && r.Grant == nil && r.Session == nil && r.Admitted == nil && r.Lease == nil && r.Workload == nil
	}
	return false
}
