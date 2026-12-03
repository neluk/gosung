//go:build linux && amd64 && cgo

package inert

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func buildReceiptFixture(t *testing.T) (string, *os.File, imagePin) {
	t.Helper()
	dir := t.TempDir()
	build := func(name string, args ...string) string {
		out := filepath.Join(dir, name)
		flags := []string{"-Wall", "-Wextra", "-Werror", "-O2", "-static", "-o", out}
		cmd := exec.Command("cc", append(flags, args...)...)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cc %s: %v %s", name, err, b)
		}
		return out
	}
	target := build("entry", "../../integration/inert/testdata/receipt-entry.c")
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	pin := imagePin{Size: int64(len(data)), Digest: hex.EncodeToString(digest[:])}
	loader := build("init", "-DBIN_DEVICE=0", "-DBIN_INODE=0", fmt.Sprintf("-DENTRY_SIZE=%d", pin.Size), "-DENTRY_SHA256=\""+pin.Digest+"\"", "../../integration/inert/testdata/receipt-init.c", "-lnettle")
	f := sealedFixture(t, data)
	pin.ID = pinFile(t, f)
	return loader, f, pin
}
func sealedFixture(t *testing.T, data []byte) *os.File {
	t.Helper()
	name, _ := syscall.BytePtrFromString("fixed-receipt-entry")
	fd, _, errno := syscall.Syscall(319, uintptr(unsafe.Pointer(name)), 3, 0) // memfd_create, ALLOW_SEALING|CLOEXEC
	if errno != 0 {
		t.Fatal(errno)
	}
	writer := os.NewFile(fd, "fixture-writer")
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Chmod(0555); err != nil {
		t.Fatal(err)
	}
	if _, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, 1033, 15); errno != 0 {
		t.Fatal(errno)
	}
	if _, err := writer.WriteAt([]byte{0}, 0); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("existing writer could modify sealed image: %v", err)
	}
	f := file(t, fmt.Sprintf("/proc/self/fd/%d", fd))
	return f
}
func pinFile(t *testing.T, f *os.File) Identity {
	t.Helper()
	id, err := fileIdentity(f)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestLaunchReceipts(t *testing.T) {
	init, image, pin := buildReceiptFixture(t)
	owner := uint32(os.Geteuid())
	if err := pin.verify(image, owner, immutableImage); err != nil {
		t.Fatal(err)
	}
	cg, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	claim := launchClaim{Run: testRun(t), Supervisor: strings.Repeat("1", 32), Watchdog: strings.Repeat("2", 32), Chrome: strings.Repeat("3", 32)}
	role := launchRole{"watchdog", owner, uint32(os.Getegid())}
	label, err := os.ReadFile("/proc/self/attr/current")
	if err != nil {
		t.Fatal(err)
	}
	fixtureLabel := strings.TrimSuffix(strings.TrimSpace(string(label)), " (enforce)")
	for _, mode := range []string{"exact", "altered-bytes", "digest", "wrong-image", "wrong-pid", "missing", "duplicate", "replay", "wrong-run", "wrong-role", "wrong-label", "wrong-uid", "wrong-invocation", "wrong-cgroup", "successor", "exit", "crash", "exec-failure"} {
		t.Run(mode, func(t *testing.T) {
			a, b := socketFiles(t)
			transport := unixConn(t, a)
			defer transport.Close()
			_ = deadline(transport)
			cmd := exec.Command(init, mode)
			cmd.Env = []string{}
			target := image
			if mode == "altered-bytes" {
				data := make([]byte, pin.Size)
				if _, err := image.ReadAt(data, 0); err != nil {
					t.Fatal(err)
				}
				data[9] ^= 1
				target = sealedFixture(t, data)
				wrong := pin
				wrong.ID = pinFile(t, target)
				if err := wrong.verify(target, owner, immutableImage); err == nil {
					t.Fatal("receiver accepted altered bytes")
				}
			}
			cmd.ExtraFiles = []*os.File{b, target}
			pidfd := -1
			cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &pidfd}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			b.Close()
			proc := os.NewFile(uintptr(pidfd), "spawn-pidfd")
			defer proc.Close()
			defer func() { transport.Close(); _ = cmd.Wait() }()
			_, returned, err := receiveOne(transport)
			if mode == "crash" || mode == "exec-failure" || mode == "altered-bytes" {
				if err == nil {
					if returned != nil {
						returned.Close()
					}
					t.Fatal("pre-exec failure produced a receipt channel")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer returned.Close()
			conn, err := toUnix(returned)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := ObserveProcess(proc); !errors.Is(err, syscall.EACCES) {
				t.Fatalf("expected nondumpable exe denial: %v", err)
			}
			oracle := managerIdentity{role.unit(), claim.Watchdog, uint32(cmd.Process.Pid)}
			v := launchVerifier{role, claim, pin, owner, string(cg), func(_ *os.File) (managerIdentity, error) { return oracle, nil }, immutableImage, func() error { return nil }, fixtureLabel}
			switch mode {
			case "digest":
				v.pin.Digest = strings.Repeat("0", 64)
			case "wrong-label":
				v.peerLabel = "wrong-profile"
			case "wrong-uid":
				v.role.uid++
			case "wrong-role":
				oracle.Unit = supervisorRole.unit()
			case "wrong-invocation":
				oracle.Invocation = claim.Chrome
			case "wrong-cgroup":
				v.group = "0::/bystander\n"
			case "successor":
				oracle.MainPID++
			}
			proof, err := v.receive(conn)
			if mode != "exact" {
				if err == nil {
					proof.Close()
					t.Fatal("accepted invalid receipt")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer proof.Close()
			actual, err := proof.observe(proc)
			if err != nil || actual.PID != cmd.Process.Pid || actual.Executable != pin.ID {
				t.Fatal(actual, err)
			}
		})
	}
}

func TestLaunchSubstitution(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "entry")
	if err := os.WriteFile(target, []byte("original"), 0500); err != nil {
		t.Fatal(err)
	}
	parent := file(t, dir)
	f, err := openAt(parent, "entry", syscall.O_RDONLY, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	id := pinFile(t, f)
	next := filepath.Join(dir, "next")
	if err := os.WriteFile(next, []byte("replacement"), 0500); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, target); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err = f.ReadAt(buf, 0); err != nil || !bytes.Equal(buf, []byte("original")) || pinFile(t, file(t, target)) == id {
		t.Fatal("opened description followed replacement")
	}
	if immutableImage(f) {
		t.Fatal("ordinary mutable file accepted")
	}
	if err := os.Symlink(target, next); err != nil {
		t.Fatal(err)
	}
	if link, err := openAt(parent, "next", syscall.O_RDONLY, true); err == nil {
		link.Close()
		t.Fatal("accepted symlink")
	}
}

func TestInertRuntimeExecFence(t *testing.T) {
	if os.Getenv("GOSUNG_TEST_LAUNCH_TSYNC") == "1" {
		runtime.LockOSThread()
		if _, _, e := syscall.Syscall6(syscall.SYS_PRCTL, 38, 1, 0, 0, 0, 0); e != 0 {
			t.Fatal(e)
		}
		if _, _, e := syscall.Syscall6(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); e != 0 {
			t.Fatal(e)
		}
		if err := lockInertImage(); err != nil {
			t.Fatal(err)
		}
		result := make(chan syscall.Errno, 1)
		go func() {
			runtime.LockOSThread()
			_, _, e := syscall.Syscall6(322, ^uintptr(0), 0, 0, 0, 0, 0)
			if e == syscall.EPERM {
				_, _, e = syscall.Syscall6(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 1, 0, 0, 0, 0)
			}
			result <- e
		}()
		if e := <-result; e != syscall.EPERM {
			t.Fatalf("post-exec thread policy: %v", e)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestInertRuntimeExecFence$")
	cmd.Env = []string{"GOSUNG_TEST_LAUNCH_TSYNC=1"}
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("runtime filter: %v %s", err, b)
	}
}
