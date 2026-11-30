package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// AdminRequest verifies the daemon's kernel UID before sending an operation.
// The daemon independently authenticates the client as UID 0.
func AdminRequest(ctx context.Context, directory string, serverUID uint32, request Request) (Response, error) {
	path := filepath.Join(directory, adminSocket)
	if _, err := protectedDirectory(directory, serverUID); err != nil {
		return Response{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Response{}, err
	}
	uid, _ := uidGID(info)
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 || uid != serverUID {
		return Response{}, errors.New("administrator socket ownership or permissions are invalid")
	}
	frame, err := encodeFrame(request)
	if err != nil {
		return Response{}, err
	}
	if _, problem := parseRequest(frame, admin); problem != "" {
		return Response{}, fmt.Errorf("invalid administrator request: %s", problem)
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	dialer := net.Dialer{}
	channel, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return Response{}, err
	}
	conn := channel.(*net.UnixConn)
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return Response{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	peer, err := peerUID(conn)
	if err != nil || peer != serverUID {
		return Response{}, errors.New("administrator socket peer UID does not match the expected gosung UID")
	}
	_, writeErr := conn.Write(frame)
	reply, err := readFrame(conn)
	if err != nil {
		return Response{}, errors.Join(writeErr, err)
	}
	result, err := parseResponse(reply)
	if err != nil {
		return Response{}, err
	}
	if result.OK && writeErr != nil {
		return Response{}, writeErr
	}
	if result.OK && !result.matchesAdminOperation(request.Operation) {
		return Response{}, errors.New("administrator response does not match the request")
	}
	return result, nil
}

func parseResponse(frame []byte) (Response, error) {
	var result Response
	fields, ok := object(frame)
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
			serviceFields, ok := object(field)
			if !ok || !matchesFields(serviceFields, []string{"state", "marker", "storage_healthy"}, "clock") {
				return Response{}, errors.New("invalid service status")
			}
			if value, exists := serviceFields["clock"]; exists &&
				!matchesObject(value, []string{"initialized", "locked", "pending"}, "fault_reason") {
				return Response{}, errors.New("invalid clock status")
			}
		case "resource":
			if !matchesObject(field, []string{"id", "adapter_uid", "watchdog_uid"}) {
				return Response{}, errors.New("invalid resource response")
			}
		case "grant":
			if !matchesObject(field, []string{"member", "resource", "day"}) {
				return Response{}, errors.New("invalid grant response")
			}
		case "session":
			if !matchesObject(field, []string{"grant", "state", "remaining_ns"}, "redeemed_at", "deadline") {
				return Response{}, errors.New("invalid session response")
			}
		case "admitted":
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

func matchesObject(value json.RawMessage, required []string, optional ...string) bool {
	fields, ok := object(value)
	return ok && matchesFields(fields, required, optional...)
}

func matchesFields(fields map[string]json.RawMessage, required []string, optional ...string) bool {
	count := len(required)
	for _, name := range required {
		if _, exists := fields[name]; !exists {
			return false
		}
	}
	for _, name := range optional {
		if _, exists := fields[name]; exists {
			count++
		}
	}
	return len(fields) == count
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
	case Initialize, Recover:
		return r.Service == nil && r.Resource == nil && r.Grant == nil && r.Session == nil && r.Admitted == nil
	}
	return false
}
