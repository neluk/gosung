package ipc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gosung/internal/lifecycle"
	"gosung/internal/policy"
)

const (
	Version          = 1
	MaxFrameBytes    = 4096
	DefaultDirectory = "/run/gosung"
	adminSocket      = "admin.sock"
	accessSocket     = "access.sock"
	requestTimeout   = 5 * time.Second
)

type Operation string

const (
	ServiceStatus   Operation = "service_status"
	Initialize      Operation = "initialize"
	Recover         Operation = "recover"
	IssueSimulated  Operation = "issue_simulated"
	EnrollResource  Operation = "enroll_resource"
	InspectResource Operation = "inspect_resource"
	RevokeSession   Operation = "revoke_session"
	Redeem          Operation = "redeem"
	Admit           Operation = "admit"
	SessionStatus   Operation = "session_status"
	Terminate       Operation = "terminate"
)

type Request struct {
	Version     int       `json:"version"`
	Operation   Operation `json:"op"`
	Member      string    `json:"member,omitempty"`
	Resource    string    `json:"resource,omitempty"`
	Day         string    `json:"day,omitempty"`
	AdapterUID  *uint32   `json:"adapter_uid,omitempty"`
	WatchdogUID *uint32   `json:"watchdog_uid,omitempty"`
}

type Grant struct {
	Member   string `json:"member"`
	Resource string `json:"resource"`
	Day      string `json:"day"`
}

type Session struct {
	Grant       lifecycle.GrantState   `json:"grant"`
	State       lifecycle.SessionState `json:"state"`
	RedeemedAt  string                 `json:"redeemed_at,omitempty"`
	Deadline    string                 `json:"deadline,omitempty"`
	RemainingNS int64                  `json:"remaining_ns"`
}

type Response struct {
	Version  int                    `json:"version"`
	OK       bool                   `json:"ok"`
	Error    string                 `json:"error,omitempty"`
	Service  *lifecycle.Diagnostics `json:"service,omitempty"`
	Resource *lifecycle.Resource    `json:"resource,omitempty"`
	Grant    *Grant                 `json:"grant,omitempty"`
	Session  *Session               `json:"session,omitempty"`
	Admitted *bool                  `json:"admitted,omitempty"`
}

type endpoint uint8

const (
	admin endpoint = iota
	access
)

const (
	invalidRequest     = "invalid_request"
	unsupportedVersion = "unsupported_version"
	unknownOperation   = "unknown_operation"
	forbidden          = "forbidden"
	tooLarge           = "frame_too_large"
	timedOut           = "timeout"
	unavailable        = "unavailable"
)

var errFrameTooLarge = errors.New("IPC frame exceeds the size limit")

func readFrame(r io.Reader) ([]byte, error) {
	frame, err := bufio.NewReaderSize(r, MaxFrameBytes).ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, errFrameTooLarge
	}
	return frame, err
}

func encodeFrame(value any) ([]byte, error) {
	out, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if len(out) >= MaxFrameBytes {
		return nil, errFrameTooLarge
	}
	return append(out, '\n'), nil
}

// object decodes an exact-key JSON object. The default struct decoder accepts
// case-insensitive keys and last-wins duplicates, which are ambiguous on a wire.
func object(frame []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(frame) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(frame))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return nil, false
		}
		fields[key] = value
	}
	if _, err := d.Token(); err != nil {
		return nil, false
	}
	_, err = d.Token()
	return fields, errors.Is(err, io.EOF)
}

func parseRequest(frame []byte, socket endpoint) (Request, string) {
	var request Request
	fields, ok := object(frame)
	if !ok || json.Unmarshal(fields["version"], &request.Version) != nil {
		return Request{}, invalidRequest
	}
	if request.Version != Version {
		return Request{}, unsupportedVersion
	}
	if json.Unmarshal(fields["op"], &request.Operation) != nil || request.Operation == "" {
		return Request{}, invalidRequest
	}
	var expected []string
	var allowed endpoint
	switch request.Operation {
	case ServiceStatus, Initialize, Recover:
		allowed = admin
	case IssueSimulated:
		allowed, expected = admin, []string{"member", "resource"}
	case EnrollResource:
		allowed, expected = admin, []string{"resource", "adapter_uid", "watchdog_uid"}
	case InspectResource:
		allowed, expected = admin, []string{"resource"}
	case RevokeSession:
		allowed, expected = admin, []string{"member", "resource", "day"}
	case Redeem, Admit, SessionStatus, Terminate:
		allowed, expected = access, []string{"member", "resource", "day"}
	default:
		return Request{}, unknownOperation
	}
	if socket != allowed {
		return Request{}, forbidden
	}
	if len(fields) != 2+len(expected) {
		return Request{}, invalidRequest
	}
	for _, key := range expected {
		if _, exists := fields[key]; !exists {
			return Request{}, invalidRequest
		}
	}
	if err := json.Unmarshal(frame, &request); err != nil {
		return Request{}, invalidRequest
	}
	for _, key := range expected {
		switch key {
		case "member":
			if !validIdentity(request.Member) {
				return Request{}, invalidRequest
			}
		case "resource":
			// An administrator can revoke a legacy grant whose resource
			// predates the registry's restricted identifier syntax.
			valid := lifecycle.ValidResourceID(request.Resource)
			if request.Operation == RevokeSession {
				valid = validIdentity(request.Resource)
			}
			if !valid {
				return Request{}, invalidRequest
			}
		case "day":
			if _, ok := parseDay(request.Day); !ok {
				return Request{}, invalidRequest
			}
		}
	}
	if request.Operation == EnrollResource {
		a, w := *request.AdapterUID, *request.WatchdogUID
		if a == 0 || w == 0 || a == ^uint32(0) || w == ^uint32(0) || a == w {
			return Request{}, invalidRequest
		}
	}
	return request, ""
}

func validIdentity(value string) bool {
	if len(value) == 0 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, c := range value {
		if unicode.IsControl(c) || c == utf8.RuneError {
			return false
		}
	}
	return true
}

func parseDay(value string) (policy.Date, bool) {
	at, err := time.Parse(time.DateOnly, value)
	if err != nil || at.Year() < 1 || at.Format(time.DateOnly) != value {
		return policy.Date{}, false
	}
	return policy.Date{Year: at.Year(), Month: at.Month(), Day: at.Day()}, true
}

func (r Request) grantID() lifecycle.GrantID {
	day, _ := parseDay(r.Day)
	return lifecycle.GrantID{Member: r.Member, Resource: r.Resource, Day: day}
}

func toGrant(id lifecycle.GrantID) *Grant {
	date := time.Date(id.Day.Year, id.Day.Month, id.Day.Day, 0, 0, 0, 0, time.UTC)
	return &Grant{Member: id.Member, Resource: id.Resource, Day: date.Format(time.DateOnly)}
}

func toSession(s lifecycle.Status) *Session {
	result := &Session{Grant: s.Grant, State: s.Session, RemainingNS: int64(s.Remaining)}
	if !s.RedeemedAt.IsZero() {
		result.RedeemedAt = s.RedeemedAt.UTC().Format(time.RFC3339Nano)
		result.Deadline = s.Deadline.UTC().Format(time.RFC3339Nano)
	}
	return result
}
