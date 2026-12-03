//go:build linux && amd64 && cgo

package inert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runQueuedHolder(t *testing.T, role string, cfg queuedConfig) {
	conn := fixtureDial(t, cfg.Holders, cfg.Deadline)
	fixtureOK(t, fixtureExpect(conn, "identify"))
	self, err := fixturePIDFD(os.Getpid())
	fixtureOK(t, err)
	defer self.Close()
	group, err := fixtureGroup(os.Getpid())
	fixtureOK(t, err)
	suffix := "-" + role + ".scope"
	if role == "successor" {
		suffix = "-successor.service"
	}
	want := fmt.Sprintf("/user.slice/user-%d.slice/user@%d.service/app.slice/%s%s",
		os.Getuid(), os.Getuid(), cfg.Stem, suffix)
	if group != want {
		t.Fatalf("fixture holder outside its expected scope: %s", group)
	}
	fixtureOK(t, fixtureJSON(conn, role, self))

	if role != "bystander" {
		var placement fixturePlacement
		fixtureOK(t, fixtureRead(conn, &placement))
		parent, err := openFixtureGroup(group)
		fixtureOK(t, err)
		defer parent.Close()
		fixtureOK(t, verifyCgroup(parent, placement.Scope))
		leaf, err := openAt(parent, workloadLeaf, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
		fixtureOK(t, err)
		defer leaf.Close()
		fixtureOK(t, verifyCgroup(leaf, placement.Leaf))
		read, write := pipe(t)
		defer write.Close()
		exe, err := os.Executable()
		fixtureOK(t, err)
		cmd := exec.Command(exe, queuedArgs(exe)[1:]...)
		cmd.Env = queuedEnvironment("workload", cfg)
		cmd.ExtraFiles = []*os.File{read}
		nativeFD := -1
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(leaf.Fd()), PidFD: &nativeFD}
		fixtureOK(t, cmd.Start())
		read.Close()
		defer func() {
			// Abort only this original child's private lifetime via EOF.
			write.Close()
			_ = cmd.Wait()
		}()
		if nativeFD < 0 {
			t.Fatal("workload did not get a pidfd")
		}
		child := os.NewFile(uintptr(nativeFD), role+"-workload-pidfd")
		defer child.Close()
		_, err = requireFixtureMember(child, group+"/"+workloadLeaf)
		fixtureOK(t, err)
		fixtureOK(t, fixtureJSON(conn, role, child))
	}
	fixtureOK(t, fixtureExpect(conn, "release"))
}

func runQueuedHandler(t *testing.T, cfg queuedConfig) {
	coord := fixtureDial(t, cfg.Control, cfg.Deadline)
	input := os.NewFile(0, "systemd-accepted-socket")
	defer input.Close()
	fixtureOK(t, fixtureJSON(coord, "accepted-at-barrier"))
	var plan queuedPlan
	fixtureOK(t, fixtureRead(coord, &plan))
	if plan.NativeOnly {
		accepted, err := toUnix(input)
		fixtureOK(t, err)
		defer accepted.Close()
		peer, _, err := Peer(accepted)
		fixtureOK(t, err)
		peer.Close()
		label, err := os.ReadFile("/proc/self/attr/current")
		fixtureOK(t, err)
		if strings.TrimSpace(string(label)) != "unconfined" {
			t.Fatalf("unprivileged probe requires an unconfined fixture process: %q", label)
		}
		// Execute the real fixed entry on systemd's accepted fd. A read-only
		// /dev/null ensures this probe can never deliver a cgroup write.
		sink, err := os.Open("/dev/null")
		fixtureOK(t, err)
		defer sink.Close()
		err = RunFixedActuator("chrome", input, sink)
		if !errors.Is(err, ErrUnverified) {
			t.Fatalf("unconfined production entry did not fail closed: %v", err)
		}
		fixtureOK(t, fixtureJSON(coord, queuedResult{Verdict: "native-entry-refused",
			Label: strings.TrimSpace(string(label)), Detail: err.Error()}))
	} else {
		// Separate wire regression, with an externally supplied fixture claim.
		// This branch has no writer and is never built into a production binary.
		conn, err := toUnix(input)
		fixtureOK(t, err)
		defer conn.Close()
		fixtureOK(t, conn.SetDeadline(cfg.Deadline))
		peer, creds, err := Peer(conn)
		fixtureOK(t, err)
		defer peer.Close()
		if creds.Uid != uint32(os.Getuid()) || creds.Gid != uint32(os.Getgid()) {
			t.Fatal("unexpected test peer credentials")
		}
		payload, err := json.Marshal(plan.Launch)
		fixtureOK(t, err)
		claim, err := decodeLaunchClaim(payload)
		fixtureOK(t, err)
		if !plan.Stop.matches(claim, gateRoles[1]) {
			t.Fatal("invalid trusted fixture stop record")
		}
		fixtureOK(t, passCredentials(conn))
		n, err := conn.Write([]byte{1})
		if err != nil || n != 1 {
			t.Fatalf("challenge write: n=%d err=%v", n, err)
		}
		packet, fds, err := receiveFilesFrom(conn, 1, creds)
		fixtureOK(t, err)
		defer fds[0].Close()
		fixtureOK(t, witnessNoKillFD())
		result := queuedResult{Verdict: "packet-rejected"}
		err = validateStopRequest(packet, plan.Stop, claim, gateRoles[1])
		switch {
		case errors.Is(err, ErrUnverified):
			result.Detail = "production validateStopRequest rejected a credentialed packet"
		case err != nil:
			t.Fatal(err)
		default:
			pid, err := requireFixtureMember(fds[0], plan.Leaf)
			fixtureOK(t, err)
			manager, err := lookupManager(cfg.Host, fds[0], false)
			fixtureOK(t, err)
			if manager.Unit != plan.Unit || manager.Invocation != plan.Stop.Invocation {
				t.Fatalf("original pidfd does not match fixture manager invocation: %+v", manager)
			}
			result = queuedResult{Verdict: "request-accepted", PID: pid,
				Detail: "production validateStopRequest accepted; delegated manager confirmed original pidfd"}
		}
		fixtureOK(t, fixtureJSON(coord, result))
	}
	fixtureOK(t, fixtureExpect(coord, "finish"))
}

type queuedWitnessRequest struct {
	Role, Group string
	Pin         Identity
}

type queuedWitnessHandle struct {
	req    queuedWitnessRequest
	pidfd  *os.File
	dir    *os.File
	events *os.File
	pid    int
}

type queuedWitnessSample struct {
	PID           int
	Exited, Empty bool
}

func startQueuedWitness(t *testing.T, q queuedRuntime) (*net.UnixConn, <-chan error) {
	t.Helper()
	local, remote := socketFiles(t)
	conn := unixConn(t, local)
	fixtureOK(t, conn.SetDeadline(q.cfg.Deadline))
	cmd := exec.Command(q.exe, queuedArgs(q.exe)[1:]...)
	cmd.Env = queuedEnvironment("witness", q.cfg)
	cmd.ExtraFiles = []*os.File{remote}
	done := startFixture(t, q.dir, cmd, "witness")
	remote.Close()
	fixtureOK(t, fixtureExpect(conn, "witness-ready"))
	return conn, done
}

func enrollQueuedWitness(t *testing.T, witness *net.UnixConn, role string, holder queuedHolder, group string) {
	t.Helper()
	fixtureOK(t, fixtureJSON(witness, "enroll"))
	fixtureOK(t, fixtureJSON(witness, queuedWitnessRequest{role, group, pin(t, holder.dir)}, holder.fd, holder.dir))
	fixtureOK(t, fixtureExpect(witness, "recorded"))
}

func assertQueuedObservation(t *testing.T, ctx context.Context, witness *net.UnixConn, phase string, oldDone, nextDone bool) {
	t.Helper()
	var result map[string]queuedWitnessSample
	fixtureOK(t, waitFixture(ctx, func() (bool, error) {
		if err := fixtureJSON(witness, "sample"); err != nil {
			return false, err
		}
		result = nil
		if err := fixtureRead(witness, &result); err != nil {
			return false, err
		}
		by, exists := result["bystander"]
		if !exists || by.Exited || by.Empty {
			return false, fmt.Errorf("bystander lost: %+v", result)
		}
		for role, done := range map[string]bool{"predecessor": oldDone, "successor": nextDone} {
			sample, enrolled := result[role]
			if role == "successor" && !enrolled && !done {
				continue
			}
			if !enrolled || (!done && (sample.Exited || sample.Empty)) {
				return false, fmt.Errorf("live workload lost or not enrolled: %+v", result)
			}
			if sample.Exited != done || sample.Empty != done {
				return false, nil
			}
		}
		return true, nil
	}))
	t.Logf("independent witness %s: %+v", phase, result)
}

func runQueuedWitness(t *testing.T) {
	conn := unixConn(t, os.NewFile(3, "witness-controller"))
	// The controller sets the external fixture deadline. Keep each observation
	// transaction bounded by the helper process's own test timeout as well.
	fixtureOK(t, conn.SetDeadline(time.Now().Add(60*time.Second)))
	fixtureOK(t, witnessNoKillFD())
	group, err := fixtureGroup(os.Getpid())
	fixtureOK(t, err)
	t.Logf("independent witness group=%s, no cgroup.kill descriptor", group)
	fixtureOK(t, fixtureJSON(conn, "witness-ready"))
	handles := make(map[string]queuedWitnessHandle)
	for {
		var action string
		fixtureOK(t, fixtureRead(conn, &action))
		switch action {
		case "finish":
			return
		case "enroll":
			var req queuedWitnessRequest
			fds, err := fixtureReceived(conn, 2, &req, nil)
			fixtureOK(t, err)
			for _, fd := range fds {
				defer fd.Close()
			}
			pidfd, dir := fds[0], fds[1]
			if _, known := handles[req.Role]; known || group == req.Group || strings.HasPrefix(group, req.Group+"/") {
				t.Fatal("duplicate enrollment or witness inside target")
			}
			pid, err := requireFixtureMember(pidfd, req.Group)
			fixtureOK(t, err)
			fixtureOK(t, fixtureReadOnly(dir))
			fixtureOK(t, verifyCgroup(dir, req.Pin))
			events, err := openAt(dir, "cgroup.events", syscall.O_RDONLY, true)
			fixtureOK(t, err)
			defer events.Close()
			fixtureOK(t, fixtureReadOnly(events))
			fixtureOK(t, witnessNoKillFD())
			handles[req.Role] = queuedWitnessHandle{req, pidfd, dir, events, pid}
			t.Logf("witness retained original role=%s PID=%d cgroup=%s pin=%+v", req.Role, pid, req.Group, req.Pin)
			fixtureOK(t, fixtureJSON(conn, "recorded"))
		case "sample":
			out := make(map[string]queuedWitnessSample)
			for role, h := range handles {
				fixtureOK(t, verifyCgroup(h.dir, h.req.Pin))
				exited, err := pollExit(h.pidfd)
				fixtureOK(t, err)
				empty, err := witnessPopulation(h.events)
				fixtureOK(t, err)
				if !exited && !empty {
					pid, err := requireFixtureMember(h.pidfd, h.req.Group)
					if err != nil {
						// The process may have crossed the exit edge after the
						// first poll. Reject any other membership change.
						ready, pollErr := pollExit(h.pidfd)
						if !ready || pollErr != nil {
							t.Fatal(err)
						}
						exited = true
					} else if pid != h.pid {
						t.Fatal("witness pidfd identity changed")
					}
				}
				out[role] = queuedWitnessSample{h.pid, exited, empty}
			}
			fixtureOK(t, fixtureJSON(conn, out))
		default:
			t.Fatal("unknown witness command")
		}
	}
}

func TestQueuedSuccessorProcess(t *testing.T) {
	role := os.Getenv(queuedHelper)
	if role == "" || os.Getenv(queuedOptIn) != "1" {
		t.Skip("queued successor fixture subprocess")
	}
	if os.Geteuid() == 0 {
		t.Fatal("requires an unprivileged fixture process")
	}
	var cfg queuedConfig
	fixtureOK(t, json.Unmarshal([]byte(os.Getenv(queuedConfigKey)), &cfg))
	if !strings.HasPrefix(cfg.Stem, "gsq-") ||
		cfg.Host != fmt.Sprintf("/run/user/%d/bus", os.Getuid()) ||
		filepath.Dir(cfg.Holders) != filepath.Dir(cfg.Control) ||
		!strings.HasPrefix(filepath.Dir(cfg.Control), "/workspaces/neluk/.staging/g2/tmp/gqr-") ||
		!time.Now().Before(cfg.Deadline) {
		t.Fatal("invalid queued successor fixture environment")
	}
	switch role {
	case "actuator":
		runQueuedHandler(t, cfg)
	case "predecessor", "successor", "bystander":
		runQueuedHolder(t, role, cfg)
	case "workload":
		lifetime := os.NewFile(3, "original-fixture-lifetime")
		defer lifetime.Close()
		_, err := io.Copy(io.Discard, lifetime)
		fixtureOK(t, err)
	case "witness":
		runQueuedWitness(t)
	default:
		t.Fatal("unknown queued successor fixture role")
	}
}
