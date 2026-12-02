//go:build linux && cgo

package selkies

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"gosung/internal/clock"
	"gosung/internal/lifecycle"
)

// ChromeRevocation is the trusted supervisor's observation after fencing
// the entire installation/resource epoch and draining outstanding work.
// The fences must prevent rollback, replay or restart through activation.
type ChromeRevocation struct {
	Run                        ChromeRun
	ObservedBoot               string
	LaunchSettled              bool
	PublishersAndPermitsFenced bool
	AdmissionClosed            bool
	NetworkClosed              bool
	NoUnresolvedFault          bool
}

// ChromeSupervisor is an in-process trust boundary, never an IPC assertion
// from an adapter, member or browser. FenceAndObserve must cover every old
// instance for the exact enrollment, including effects of a create request
// whose response was lost. It must establish that no process escaped the
// reserved scope and that no external restart or queued request can restore
// a publisher, workload or permit. It must verify closure of every browser
// delivery path (including broker and retained connections), resource
// network effects and independent enforcement faults. These conditions must
// remain true after this method returns. It must honor cancellation and may
// not re-enter the inventory or lifecycle service while reconciling.
type ChromeSupervisor interface {
	FenceAndObserve(context.Context, ChromeRun) (ChromeRevocation, error)
}

type ChromeQuiescenceVerifier struct {
	inventory  *RunInventory
	supervisor ChromeSupervisor
	bootID     func() (string, error)
	inspect    func(context.Context, ChromeRun) error
}

var _ lifecycle.InterruptionVerifier = (*ChromeQuiescenceVerifier)(nil)

// NewChromeQuiescenceVerifier is for trusted host composition. The supervisor
// must provide the permanent fences. The verifier separately checks the local
// Docker daemon and dedicated kernel cgroups. The stock daemon supplies no
// supervisor, and therefore no verifier.
func NewChromeQuiescenceVerifier(inventory *RunInventory, supervisor ChromeSupervisor) (*ChromeQuiescenceVerifier, error) {
	if inventory == nil || supervisor == nil {
		return nil, errRunInventory
	}
	return &ChromeQuiescenceVerifier{
		inventory: inventory, supervisor: supervisor, bootID: (clock.Native{}).BootID,
		inspect: func(ctx context.Context, run ChromeRun) error {
			return inspectChromeRuntime(ctx, inventory.path, run)
		},
	}, nil
}

func (v *ChromeQuiescenceVerifier) VerifyQuiescence(ctx context.Context, previous lifecycle.InterruptedService) error {
	if ctx == nil || v == nil || v.inventory == nil || v.supervisor == nil || v.bootID == nil || v.inspect == nil {
		return errRunInventory
	}
	return v.inventory.withRecord(func(dir *os.File, record runRecord) error {
		binding := record.Run.Binding
		if previous.Installation != binding.Installation || previous.Epoch != binding.Epoch ||
			previous.BootID != binding.BootID || previous.Resource != binding.Resource ||
			previous.SafetyEvent < max(binding.SafetyEvent, record.RevocationEvent) {
			return fmt.Errorf("%w: prior service does not match the reserved authority", errRunInventory)
		}
		if record.PublisherOpen {
			return errors.New("prior Chrome publisher fault provenance is unresolved")
		}
		if record.Fault != "" {
			return fmt.Errorf("%w: recorded %s fault", errRunInventory, record.Fault)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// A failed or interrupted recheck must not leave the old positive
		// observation available for rotation to another authority.
		if record.RevocationEvent != previous.SafetyEvent || record.VerifiedBoot != "" {
			record.RevocationEvent = previous.SafetyEvent
			record.VerifiedBoot = ""
			if err := publishRun(dir, record); err != nil {
				return err
			}
		}
		boot, err := v.bootID()
		if err != nil || !clock.ValidBootID(boot) {
			return errors.Join(errors.New("unable to establish observer boot identity"), err)
		}
		observation, err := v.supervisor.FenceAndObserve(ctx, record.Run)
		if err != nil {
			return err
		}
		if observation.Run != record.Run || observation.ObservedBoot != boot {
			return errors.New("Chrome revocation observation does not match the run and host boot")
		}
		switch {
		case !observation.LaunchSettled:
			return errors.New("prior Chrome launch is unresolved")
		case !observation.PublishersAndPermitsFenced:
			return errors.New("prior Chrome publisher or authorization is unfenced")
		case !observation.AdmissionClosed:
			return errors.New("prior Chrome admission paths are unresolved")
		case !observation.NetworkClosed:
			return errors.New("prior Chrome network effects are unresolved")
		case !observation.NoUnresolvedFault:
			return errors.New("prior independent enforcement fault is unresolved")
		}
		if err := v.inspect(ctx, record.Run); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		record.VerifiedBoot = boot
		if err := publishRun(dir, record); err != nil {
			return err
		}
		return ctx.Err()
	})
}

func inspectChromeRuntime(ctx context.Context, configDir string, run ChromeRun) error {
	if run.Native {
		return errors.New("native Chrome requires its independently owned verifier")
	}
	if err := verifyHostCgroupView(); err != nil {
		return err
	}
	docker := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "/usr/bin/docker", append([]string{"--host=unix:///var/run/docker.sock"}, args...)...)
		cmd.Env = []string{"DOCKER_CONFIG=" + configDir}
		return cmd.Output()
	}
	mode, err := docker("info", "--format", "{{.CgroupDriver}} {{.CgroupVersion}}")
	if err != nil || strings.TrimSpace(string(mode)) != "systemd 2" {
		return errors.Join(errors.New("could not verify local Docker systemd cgroup v2 runtime"), err)
	}
	if err := verifyNoContainers(run, docker); err != nil {
		return err
	}
	for _, group := range []string{
		filepath.Join("/sys/fs/cgroup", run.WorkloadSlice()),
		filepath.Join("/sys/fs/cgroup/system.slice", run.SupervisorUnit()),
	} {
		if err := verifyEmptyGroup(group); err != nil {
			return err
		}
	}
	return nil
}

func verifyNoContainers(run ChromeRun, docker func(...string) ([]byte, error)) error {
	// Match the reservation even without a creation receipt. Also check the
	// immutable ID separately so a renamed/relabelled container cannot escape.
	filters := []string{"name=" + run.ContainerName(), "label=" + run.ContainerLabel()}
	if run.ContainerID != "" {
		filters = append(filters, "id="+run.ContainerID)
	}
	for _, filter := range filters {
		data, err := docker("container", "ls", "--all", "--quiet", "--no-trunc", "--filter", filter)
		if err != nil {
			return fmt.Errorf("could not inspect scoped Docker containers: %w", err)
		}
		if len(bytes.TrimSpace(data)) != 0 {
			// Even a stopped object can be restarted. A conflicting name or
			// label is unresolved identity, and is left alone.
			return errors.New("a scoped or conflicting Docker container still exists")
		}
	}
	return nil
}

func verifyHostCgroupView() error {
	host, err := os.Stat("/proc/1/ns/cgroup")
	if err != nil {
		return err
	}
	self, err := os.Stat("/proc/self/ns/cgroup")
	if err != nil {
		return err
	}
	if !os.SameFile(host, self) {
		return errors.New("trusted host cgroup v2 view is unavailable")
	}
	return verifyFullCgroupMount()
}

func verifyFullCgroupMount() error {
	const root = "/sys/fs/cgroup"
	const cgroup2 = 0x63677270
	var fs syscall.Statfs_t
	if err := syscall.Statfs(root, &fs); err != nil {
		return err
	}
	if fs.Type != cgroup2 {
		return errors.New("trusted host cgroup v2 view is unavailable")
	}
	if info, err := os.Stat(filepath.Join(root, "system.slice")); err != nil || !info.IsDir() {
		return errors.Join(errors.New("host system.slice is unavailable"), err)
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(mounts), "\n") {
		mount, source, ok := strings.Cut(line, " - ")
		fields := strings.Fields(mount)
		if ok && len(fields) >= 6 && fields[3] == "/" && fields[4] == root && strings.HasPrefix(source, "cgroup2 ") {
			return nil
		}
	}
	return errors.New("full cgroup v2 mount is unavailable")
}

func verifyEmptyGroup(path string) error {
	// Check the directory separately so a missing events file inside an
	// existing scope cannot be mistaken for an absent cgroup.
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(path, "cgroup.events"))
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(data, []byte("populated 0\n")) {
		return errors.New("scoped cgroup is populated or its state is unknown")
	}
	return nil
}
