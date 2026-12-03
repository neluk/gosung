//go:build linux && amd64

package inert_test

import (
	"os"
	"strings"
	"testing"
)

func properties(t *testing.T, file string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../units/" + file)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if _, seen := got[key]; seen {
			t.Fatalf("%s repeats %s", file, key)
		}
		got[key] = value
	}
	return got
}

func check(t *testing.T, unit string, want map[string]string) {
	t.Helper()
	got := properties(t, unit)
	for k, v := range want {
		if observed, ok := got[k]; !ok || observed != v {
			t.Errorf("%s %s=%q, want %q", unit, k, observed, v)
		}
	}
}

func TestFixedManagerGraph(t *testing.T) {
	const prefix = "gosung2b2c1-"
	const slice = "system-gosung2b2c1.slice"
	const caps = "CAP_SETGID CAP_SETPCAP"
	for _, role := range []struct{ name, uid, gid string }{
		{"chrome", "271820104", "271820104"}, {"watchdog", "271820103", "271820105"}, {"supervisor", "271820107", "271820106"},
	} {
		unit := prefix + role.name + ".service"
		check(t, unit, map[string]string{"User": role.uid, "Group": role.gid, "Slice": slice, "SupplementaryGroups": "",
			"Delegate": "no", "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "KillMode": "control-group",
			"KillSignal": "SIGKILL", "CapabilityBoundingSet": caps, "AmbientCapabilities": caps,
			"ExecStart":       "/var/lib/gosung-phase2b2c3/bin/init-" + role.name,
			"AppArmorProfile": "gosung2b2c3-" + role.name, "AssertSecurity": "apparmor"})
		if role.name == "supervisor" {
			check(t, unit, map[string]string{"Type": "notify", "NotifyAccess": "main", "WatchdogSec": "1s", "WatchdogSignal": "SIGKILL", "Restart": "on-failure", "FileDescriptorStoreMax": "1", "FileDescriptorStorePreserve": "yes"})
			continue
		}
		dependency := prefix + "supervisor.service"
		if role.name == "chrome" {
			dependency += " " + prefix + "watchdog.service"
		}
		check(t, unit, map[string]string{"BindsTo": dependency, "After": dependency, "Sockets": prefix + role.name + ".socket", "ExitType": "main", "Restart": "no"})
		check(t, prefix+role.name+".socket", map[string]string{"TriggerLimitIntervalSec": "infinity", "TriggerLimitBurst": "1", "FlushPending": "yes", "RemoveOnStop": "yes"})
		for _, stem := range []string{prefix + role.name, prefix + "kill-" + role.name} {
			accept := "no"
			if strings.Contains(stem, "kill-") {
				accept = "yes"
			}
			check(t, stem+".socket", map[string]string{"Accept": accept, "SocketMode": "0600", "SocketUser": "271820107", "ListenSequentialPacket": "/run/gosung-phase2b2c3/" + stem + ".sock"})
		}
		socket := prefix + "kill-" + role.name + ".socket"
		handler := prefix + "kill-" + role.name + "@.service"
		check(t, socket, map[string]string{"MaxConnections": "1", "RemoveOnStop": "yes"})
		check(t, handler, map[string]string{"User": "271820108", "Group": "271820108", "ExecStart": "/var/lib/gosung-phase2b2c3/bin/gosung-inert-role kill-" + role.name, "StandardInput": "socket", "Before": unit, "Type": "oneshot", "RefuseManualStart": "yes", "AppArmorProfile": "gosung2b2c3-kill-" + role.name, "CapabilityBoundingSet": "", "AmbientCapabilities": "", "StandardOutput": "file:/sys/fs/cgroup/system.slice/" + slice + "/" + unit + "/cgroup.kill"})
		for _, name := range []string{socket, handler} {
			got := properties(t, name)
			for _, dependency := range []string{"After", "BindsTo", "Conflicts", "OnFailure", "OnSuccess", "PartOf", "Requisite", "Requires", "Wants"} {
				if value, ok := got[dependency]; ok {
					t.Errorf("%s adds an unexpected explicit dependency %s=%q", name, dependency, value)
				}
			}
		}
		if service, ok := properties(t, socket)["Service"]; ok {
			t.Errorf("%s overrides its matching actuator template with %q", socket, service)
		}
	}
}
