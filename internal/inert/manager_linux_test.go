//go:build linux && amd64 && cgo

package inert

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Explicit normal-user inspection of the current test's own pre-existing
// manager scope. No unit is created, activated or changed.
func TestHostManagerPidfd(t *testing.T) {
	if os.Getenv("GOSUNG_INSPECT_OWN_MANAGER_SCOPE") != "1" {
		t.Skip("host scope inspection")
	}
	fd, _, errno := syscall.Syscall(434, uintptr(os.Getpid()), 0, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	f := os.NewFile(fd, "self-pidfd")
	defer f.Close()
	m, err := lookupManager("/run/dbus/system_bus_socket", f, false)
	if err != nil {
		t.Fatal(err)
	}
	cg, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	if m.Unit != path.Base(strings.TrimSpace(string(cg))) {
		t.Fatalf("manager=%+v cgroup=%s", m, cg)
	}
	link, err := os.Readlink("/run/systemd/units/invocation:" + m.Unit)
	if err != nil || link != m.Invocation {
		t.Fatalf("manager=%+v invocation symlink=%q err=%v", m, link, err)
	}
	// Also verify the service MainPID reply path using rigpa's already-running
	// user manager. Only observations are made through the system manager.
	service := fmt.Sprintf("user@%d.service", os.Geteuid())
	val, err := exec.Command("/usr/bin/systemctl", "show", "--no-pager", "-p", "MainPID", "--value", service).Output()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(val)))
	if err != nil || pid <= 1 {
		t.Fatalf("existing user manager MainPID %q", val)
	}
	fd, _, errno = syscall.Syscall(434, uintptr(pid), 0, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	manager := os.NewFile(fd, "user-manager-pidfd")
	defer manager.Close()
	svc, err := lookupManager("/run/dbus/system_bus_socket", manager, true)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.Readlink("/run/systemd/units/invocation:" + service)
	if err != nil || svc.Unit != service || svc.Invocation != expected || svc.MainPID != uint32(pid) {
		t.Fatalf("service evidence=%+v expected %s %v", svc, expected, err)
	}
	t.Logf("existing service %s MainPID=%d invocation=%s", svc.Unit, svc.MainPID, svc.Invocation)
	t.Logf("live pidfd unit=%s invocation=%s membership=%s", m.Unit, m.Invocation, cg)
}
