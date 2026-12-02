//go:build linux && amd64 && cgo

package inert

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

func TestIndependentWatchdog(t *testing.T) {
	for _, scenario := range []string{"normal", "sigkill", "stale-heartbeat", "stale-generation",
		"restart", "watchdog-kill", "simultaneous", "immutable-deadline"} {
		t.Run(scenario, func(t *testing.T) {
			state := file(t, t.TempDir())
			run := testRun(t)
			now, err := (clock.Native{}).Observe()
			if err != nil {
				t.Fatal(err)
			}
			lifetime := 4 * time.Second
			if scenario == "immutable-deadline" {
				lifetime = 150 * time.Millisecond
			}
			cfg := watchConfig{run, WatchLimits{now.BootBefore + lifetime, now.Wall.Add(lifetime), 350 * time.Millisecond}}

			supervisorIn, supervisorOut := pipe(t)
			heartbeatIn, heartbeatOut := pipe(t)
			supervisor, sLog := spawn(t, "holder", nil, supervisorIn, heartbeatOut)
			supervisorIn.Close()
			ready(t, sLog)
			inertIn, inertOut := pipe(t)
			workload, wLog := spawn(t, "holder", nil, inertIn)
			inertIn.Close()
			ready(t, wLog)
			watcher, wdLog := spawn(t, "watchdog", cfg, heartbeatIn, inertOut, state)
			heartbeatIn.Close()
			inertOut.Close()
			ready(t, wdLog)

			// All three processes are independently identifiable. The pipe is
			// an inert fixture actuator, never a claim of native cgroup kill.
			for _, p := range []*child{supervisor, workload, watcher} {
				observe(t, p.pidfd)
			}
			send := func(target Run, sequence uint64) {
				if err := json.NewEncoder(heartbeatOut).Encode(Heartbeat{target, sequence}); err != nil {
					t.Fatal(err)
				}
			}
			want := SupervisorGone
			switch scenario {
			case "normal", "restart":
				heartbeatOut.Close()
				supervisorOut.Close()
				if err := supervisor.wait(); err != nil {
					t.Fatal(err)
				}
			case "sigkill":
				heartbeatOut.Close()
				_ = supervisor.cmd.Process.Kill()
				if err := supervisor.wait(); err == nil {
					t.Fatal("expected killed supervisor")
				}
			case "stale-heartbeat":
				send(run, 1)
				want = HeartbeatLost
			case "stale-generation":
				stale := run
				stale.Generation = lease.NewToken()
				send(stale, 1)
				want = InvalidUpdate
			case "immutable-deadline":
				send(run, 1)
				want = Deadline
			case "watchdog-kill", "simultaneous":
				want = WatchFailed
				_ = watcher.cmd.Process.Kill()
				if scenario == "simultaneous" {
					_ = supervisor.cmd.Process.Kill()
				}
				if err := watcher.wait(); err == nil {
					t.Fatal("expected watchdog interruption")
				}
			}
			if want != WatchFailed {
				if got := line(t, wdLog); got != string(want) {
					t.Fatalf("wanted %s, got %s", want, got)
				}
				if err := watcher.wait(); err != nil {
					t.Fatal(err)
				}
			}
			awaitExit(t, workload)
			if err := workload.wait(); err != nil {
				t.Fatal(err)
			}
			if scenario == "restart" {
				restartIn, _ := pipe(t)
				dummyIn, dummyOut := pipe(t)
				again, out := spawn(t, "watchdog", cfg, restartIn, dummyOut, state)
				defer dummyIn.Close()
				restartIn.Close()
				dummyOut.Close()
				ready(t, out)
				if got := line(t, out); got != string(WatchFailed) {
					t.Fatalf("old run restarted: %s", got)
				}
				if err := again.wait(); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("%s: inert scoped pipe holder exited; PID 1 containment untested", scenario)
		})
	}
}

func awaitExit(t *testing.T, c *child) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for {
		exited, err := pollExit(c.pidfd)
		if err != nil {
			t.Fatal(err)
		}
		if exited {
			return
		}
		if time.Now().After(until) {
			t.Fatal("inert process still alive")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestProfileCustody(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "worker")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(path, "study-fixture")
	if err := os.WriteFile(note, []byte("study data"), 0600); err != nil {
		t.Fatal(err)
	}
	parent, original := file(t, home), file(t, path)
	statePath := filepath.Join(home, "custody")
	if err := os.Mkdir(statePath, 0700); err != nil {
		t.Fatal(err)
	}
	state := file(t, statePath)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	pinParent, pinProfile := pin(t, parent), pin(t, original)
	run := testRun(t)
	p, err := AcquireProfile(parent, state, pinParent, pinProfile, uid, gid, run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if p.dir != nil {
			p.dir.Close()
		}
		if p.state != nil {
			p.state.Close()
		}
		if p.supervisor != nil {
			p.supervisor.Close()
		}
	})
	competing := func() {
		t.Helper()
		if other, err := AcquireProfile(parent, state, pinParent, pinProfile, uid, gid, run); !errors.Is(err, syscall.EWOULDBLOCK) {
			if other != nil {
				other.dir.Close()
			}
			t.Fatalf("competing open: %v", err)
		}
	}
	connect := func() (*child, *os.File) {
		a, b := socketFiles(t)
		u := unixConn(t, a)
		e := expected(t, u, run, ProfileHandle)
		e.Object, e.ProfileUID, e.ProfileGID = pinProfile, uid, gid
		input, closeControl := pipe(t)
		supervisor, output := spawn(t, "profile-supervisor", e, b, input)
		input.Close()
		b.Close()
		descriptor, err := p.Attach(run, supervisor.pidfd, observe(t, supervisor.pidfd))
		if err != nil {
			t.Fatal(err)
		}
		if err := Send(u, e.Message, descriptor); err != nil {
			t.Fatal(err)
		}
		descriptor.Close()
		ready(t, output)
		return supervisor, closeControl
	}
	first, _ := connect()
	competing()
	if f, err := p.Attach(run, first.pidfd, observe(t, first.pidfd)); f != nil || err == nil {
		t.Fatal("second owner while first is still live")
	}
	if err := first.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := first.wait(); err == nil {
		t.Fatal("expected supervisor SIGKILL")
	}
	competing()
	second, control := connect()
	competing()
	workIn, workOut := pipe(t)
	work, log := spawn(t, "holder", nil, workIn)
	workIn.Close()
	ready(t, log)
	control.Close()
	if err := second.wait(); err != nil {
		t.Fatal(err)
	}
	if err := p.Release(run, nil, nil, nil); err == nil {
		t.Fatal("released profile without kernel scope evidence")
	}
	competing()
	independentFixtureCheck := func() error {
		exited, err := pollExit(work.pidfd)
		if err != nil || !exited {
			return ErrUnverified
		}
		return nil
	}
	if err := p.release(run, independentFixtureCheck); err == nil {
		t.Fatal("profile reusable before workload exited")
	}
	workOut.Close()
	awaitExit(t, work)
	if err := work.wait(); err != nil {
		t.Fatal(err)
	}
	if err := p.release(run, independentFixtureCheck); err != nil {
		t.Fatal(err)
	}
	reused, err := AcquireProfile(parent, state, pinParent, pinProfile, uid, gid, testRun(t))
	if err != nil {
		t.Fatal(err)
	}
	// Lose the custodian and every retained fd with the marker still armed.
	reused.dir.Close()
	reused.state.Close()
	if reopened, err := AcquireProfile(parent, state, pinParent, pinProfile, uid, gid, testRun(t)); reopened != nil || !errors.Is(err, syscall.EEXIST) {
		t.Fatal("custodian loss permitted profile reuse", err)
	}
	got, err := os.ReadFile(note)
	if err != nil || string(got) != "study data" {
		t.Fatalf("synthetic profile data: %s %v", got, err)
	}

	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if replacement, err := AcquireProfile(parent, state, pinParent, pinProfile, uid, gid, run); replacement != nil || err == nil {
		t.Fatal("followed profile symlink")
	}
}

func TestRollback(t *testing.T) {
	for _, mode := range []string{"complete", "missing-evidence", "stale-run", "stale-boot", "unexpected-file",
		"missing-file", "changed-inode", "archive-hash", "unexpected-socket", "changed-parent", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			parent := t.TempDir()
			if err := os.Chmod(parent, 0700); err != nil {
				t.Fatal(err)
			}
			run := testRun(t)
			tree, err := NewDisposable(parent, run)
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Close()
			if err := os.Mkdir(filepath.Join(tree.Path(), "profile"), 0700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(tree.Path(), "profile", "document")
			if err := os.WriteFile(target, []byte("inert data"), 0600); err != nil {
				t.Fatal(err)
			}
			if mode != "missing-evidence" {
				if err := tree.Seal([]string{"profile", "profile/document"}); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "stale-run":
				run.ID = lease.NewToken()
			case "stale-boot":
				run.Boot = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
			case "unexpected-file":
				if err := os.WriteFile(filepath.Join(tree.Path(), "extra"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-file":
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			case "changed-inode":
				if err := os.Rename(target, target+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, []byte("inert data"), 0600); err != nil {
					t.Fatal(err)
				}
			case "archive-hash":
				path := filepath.Join(parent, tree.name+".archive.json")
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				b[0] ^= 3
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			case "unexpected-socket":
				cwd, err := os.Open(".")
				if err != nil {
					t.Fatal(err)
				}
				defer cwd.Close()
				if err := os.Chdir(tree.Path()); err != nil {
					t.Fatal(err)
				}
				socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: "unexpected.sock", Net: "unix"})
				_ = cwd.Chdir()
				if err != nil {
					t.Fatal(err)
				}
				socket.SetUnlinkOnClose(false)
				defer socket.Close()
			case "changed-parent":
				if err := os.Rename(parent, parent+".saved"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Rename(parent+".saved", parent) })
			case "symlink":
				if err := os.Symlink(target, filepath.Join(tree.Path(), "replacement")); err != nil {
					t.Fatal(err)
				}
			}
			err = tree.Erase(run)
			path := tree.Path()
			if mode == "complete" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("fixture survived")
				}
				if _, err := os.Stat(filepath.Join(parent, tree.name+".archive.json")); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("unverified cleanup executed")
			}
			if mode == "changed-parent" {
				path = filepath.Join(parent+".saved", tree.name)
			}
			if _, err := os.Stat(filepath.Join(path, "profile")); err != nil {
				t.Fatal("guard mutated fixture:", err)
			}
		})
	}
}

func TestRollbackLifetimeGuards(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	run := testRun(t)
	d, err := NewDisposable(parent, run)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	path := filepath.Join(d.Path(), "inert")
	if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	control, stop := pipe(t)
	process, log := spawn(t, "holder", nil, control)
	control.Close()
	ready(t, log)
	if err := d.Track(process.pidfd, observe(t, process.pidfd)); err != nil {
		t.Fatal(err)
	}
	if err := d.Seal([]string{"inert"}); err == nil {
		t.Fatal("sealing with a live process succeeded")
	}
	if err := d.Erase(run); err == nil {
		t.Fatal("erased during active lifetime")
	}
	stop.Close()
	if err := process.wait(); err != nil {
		t.Fatal(err)
	}
	if err := d.Seal([]string{"inert"}); err != nil {
		t.Fatal(err)
	}
	held := file(t, path)
	if err := d.Erase(run); err == nil {
		t.Fatal("erased while a handle remained open")
	}
	held.Close()
	if err := d.Erase(run); err != nil {
		t.Fatal(err)
	}
}
