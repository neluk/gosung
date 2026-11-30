//go:build linux && cgo

package integration

import (
	"context"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/policy"
)

type shiftedWall time.Duration

func (offset shiftedWall) Observe() (clock.Observation, error) {
	observation, err := (clock.Native{}).Observe()
	observation.Wall = observation.Wall.Add(time.Duration(offset))
	return observation, err
}

// TestLiveController is built as a test executable. Only the live harness
// uses the alternate wall source to place policy cutoff seconds ahead of the
// real elapsed clock. The watchdog and browser supervisor still use native
// clocks. Production binaries have no shifted-clock entry point.
func TestLiveController(t *testing.T) {
	if os.Getenv("GOSUNG_PHASE5_TEST_CONTROLLER") != "1" {
		t.Skip("live test subprocess")
	}
	offset, err := strconv.ParseInt(os.Getenv("GOSUNG_WALL_OFFSET_NS"), 10, 64)
	if err != nil || offset < 0 {
		t.Fatal("invalid test-only wall offset")
	}
	p, err := policy.ParseYAML([]byte("timezone: UTC\nreward_minutes: 30\ndaily_cutoff: \"19:00\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := lifecycle.OpenServiceWithClock(os.Getenv("GOSUNG_DB"), p, shiftedWall(offset), os.Getenv("GOSUNG_PROVISION") == "1")
	if service == nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Log(err)
	}
	gid, err := strconv.ParseUint(os.Getenv("GOSUNG_ACCESS_GID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	duration, err := time.ParseDuration(os.Getenv("GOSUNG_LEASE_DURATION"))
	if err != nil {
		t.Fatal(err)
	}
	renewal, err := time.ParseDuration(os.Getenv("GOSUNG_LEASE_RENEWAL"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := ipc.ListenWithTiming(service, os.Getenv("GOSUNG_SOCKET_DIR"), uint32(gid), lease.Timing{Duration: duration, Renewal: renewal})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	select {
	case <-ctx.Done():
	case err := <-server.Errors():
		t.Error(err)
	}
	shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if err := server.Shutdown(shutdown); err != nil {
		t.Log(err)
	}
}
