//go:build linux && amd64

package inert

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func releaseClaim(t *testing.T) launchClaim {
	t.Helper()
	return launchClaim{
		Run: testRun(t), Supervisor: strings.Repeat("1", 32),
		Watchdog: strings.Repeat("2", 32), Chrome: strings.Repeat("3", 32),
		Limits: WatchLimits{time.Minute, time.Unix(2_000_000_000, 0).UTC(), time.Second},
	}
}

func TestNativeReleaseClaimRequiresDistinctLiveBootInvocationsAndLimits(t *testing.T) {
	c := releaseClaim(t)
	check := func(claim launchClaim, want bool) {
		t.Helper()
		data, err := json.Marshal(claim)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeLaunchClaim(data)
		if (err == nil) != want || want && got != claim {
			t.Fatalf("got %+v, %v", got, err)
		}
	}
	check(c, true)
	invalid := c
	invalid.Chrome = c.Watchdog
	check(invalid, false)
	invalid = c
	invalid.Run.Boot = ""
	check(invalid, false)
	invalid = c
	invalid.Limits.Heartbeat = 2 * time.Second
	check(invalid, false)
	invalid = c
	invalid.Limits.WallDeadline = time.Time{}
	check(invalid, false)
}

func TestFixedStopRejectsQueuedPredecessorEvenWithSameCgroupPins(t *testing.T) {
	first := releaseClaim(t)
	target := gateRoles[1]
	stop := stopClaim{first.Run, first.Chrome, Identity{31, 1}, Identity{31, 2}, Identity{31, 3}}
	packet, err := json.Marshal(stop)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateStopRequest(packet, stop, first, target); err != nil {
		t.Fatal(err)
	}

	second := first
	second.Chrome = strings.Repeat("4", 32)
	second.Run.Generation = strings.Repeat("5", 32)
	nextStop := stop
	nextStop.Run, nextStop.Invocation = second.Run, second.Chrome
	if err := validateStopRequest(packet, nextStop, second, target); err == nil {
		t.Fatal("accepted queued packet with successor claim and unchanged cgroup")
	}
	if err := validateStopRequest(packet, stop, second, target); err == nil {
		t.Fatal("accepted stale protected stop claim")
	}
	if err := validateStopRequest(packet, stop, first, gateRoles[0]); err == nil {
		t.Fatal("accepted packet at wrong fixed actuator")
	}
	stop.Kill = stop.Leaf
	if stop.matches(first, target) {
		t.Fatal("accepted directory as cgroup.kill pin")
	}
}
