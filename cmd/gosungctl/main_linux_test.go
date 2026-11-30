package main

import (
	"slices"
	"strings"
	"testing"

	"gosung/internal/ipc"
)

func TestAdministratorCommandArguments(t *testing.T) {
	for _, tt := range []struct {
		line string
		op   ipc.Operation
	}{
		{"status", ipc.ServiceStatus}, {"initialize", ipc.Initialize}, {"recover", ipc.Recover},
		{"issue-simulated member resource", ipc.IssueSimulated}, {"enroll resource 1000 1001", ipc.EnrollResource},
		{"resource resource", ipc.InspectResource}, {"revoke member resource 2025-04-03", ipc.RevokeSession},
		{"", ""}, {"admit member resource 2025-04-03", ""}, {"initialize extra", ""}, {"enroll resource -1 1000", ""},
		{"issue-simulated member", ""}, {"revoke member resource", ""}, {"enroll resource 4294967296 1000", ""},
	} {
		t.Run(tt.line, func(t *testing.T) {
			r, err := command(strings.Fields(tt.line))
			if (err == nil) != (tt.op != "") || r.Operation != tt.op || r.Version != ipc.Version {
				t.Fatalf("command = %+v, %v; want %q", r, err, tt.op)
			}
			if r.Operation == ipc.EnrollResource && !slices.Equal([]uint32{*r.AdapterUID, *r.WatchdogUID}, []uint32{1000, 1001}) {
				t.Fatalf("UID bindings = %d, %d", *r.AdapterUID, *r.WatchdogUID)
			}
		})
	}
}
