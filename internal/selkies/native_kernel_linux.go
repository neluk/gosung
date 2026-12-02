//go:build linux && amd64 && cgo

package selkies

/*
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <unistd.h>

static int isolate_worker(void) {
#define DENY(nr) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
                 BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
	struct sock_filter instructions[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		// Chrome needs a local stream listener for its profile singleton.
		// The private mount view limits bindable paths and connect is denied.
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 7),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 0, 4),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
		BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~(SOCK_CLOEXEC | SOCK_NONBLOCK)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
		DENY(__NR_connect),
		DENY(__NR_io_uring_setup),
		DENY(__NR_pidfd_getfd),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog filter = {sizeof(instructions) / sizeof(instructions[0]), instructions};
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		return -1;
	return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter);
#undef DENY
}

static int signal_pidfd(int fd, int sig) {
	return syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0);
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"gosung/internal/lease"
)

const chromeProgram = "/usr/bin/google-chrome"

// ExecOfflineChrome runs in the child already placed in the workload cgroup.
// The filter is inherited across exec and by all Chrome descendants. Chrome
// retains its own sandbox. No network sockets or browser control fds enter.
func ExecOfflineChrome(profile string) error {
	if os.Geteuid() == 0 || !filepath.IsAbs(profile) || filepath.Clean(profile) != profile {
		return errors.New("Chrome needs a private profile and a dedicated non-root UID")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := isolateWorkerThread(); err != nil {
		return err
	}
	const statusFD = 3
	syscall.CloseOnExec(statusFD)
	if n, err := syscall.Write(statusFD, []byte("R")); err != nil || n != 1 {
		return errors.Join(errors.New("workload supervisor status pipe is unavailable"), err)
	}
	err := syscall.Exec(chromeProgram, []string{chromeProgram, "--headless", "--no-first-run",
		"--disable-background-networking", "--disable-sync", "--user-data-dir=" + profile, "about:blank"},
		[]string{"HOME=" + profile, "XDG_CONFIG_HOME=" + profile, "XDG_CACHE_HOME=" + profile, "PATH=/usr/bin:/bin"})
	_, _ = syscall.Write(statusFD, []byte("F"))
	return err
}

func isolateWorkerThread() error {
	if rc, err := C.isolate_worker(); rc != 0 {
		return fmt.Errorf("apply offline workload filter: %w", err)
	}
	return nil
}

type nativeKernel struct {
	root    *os.File
	program string
	profile string
	uid     uint32
	gid     uint32
}

type nativeChild struct {
	pidfd int
	done  chan struct{}
	err   error // written before done is closed
}

func runGroup(run ChromeRun) string { return "run-" + run.ID }

func (k nativeKernel) group(run ChromeRun) (*os.File, uint64, error) {
	if !run.Native || !lease.ValidToken(run.ID) {
		return nil, 0, errRunInventory
	}
	fd, err := syscall.Openat(int(k.root.Fd()), runGroup(run),
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), runGroup(run))
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Ino, nil
}

func (k nativeKernel) createGroup(run ChromeRun) (*os.File, uint64, error) {
	if !run.Native || !lease.ValidToken(run.ID) {
		return nil, 0, errRunInventory
	}
	if err := syscall.Mkdirat(int(k.root.Fd()), runGroup(run), 0755); err != nil {
		return nil, 0, err
	}
	return k.group(run)
}

func (k nativeKernel) spawn(group *os.File) (*nativeChild, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer read.Close()
	defer write.Close()
	cmd := exec.Command(k.program, "workload", "-profile", k.profile)
	cmd.ExtraFiles = []*os.File{write}
	cmd.Env = []string{}
	child := &nativeChild{pidfd: -1, done: make(chan struct{})}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: k.uid, Gid: k.gid, Groups: []uint32{}},
		UseCgroupFD: true, CgroupFD: int(group.Fd()), PidFD: &child.pidfd,
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	write.Close()
	go func() {
		child.err = cmd.Wait()
		close(child.done)
	}()
	if child.pidfd < 0 {
		return child, errors.New("kernel did not return the scoped Chrome pidfd")
	}
	if err := read.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return child, err
	}
	status, err := io.ReadAll(io.LimitReader(read, 3))
	if err != nil || string(status) != "R" {
		return child, errors.Join(errors.New("offline Chrome exec was not confirmed"), err)
	}
	if rc, err := C.signal_pidfd(C.int(child.pidfd), 0); rc != 0 {
		return child, fmt.Errorf("confirm the scoped Chrome process: %w", err)
	}
	return child, nil
}

func groupEmpty(group *os.File) (bool, error) {
	fd, err := syscall.Openat(int(group.Fd()), "cgroup.events", syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), "cgroup.events")
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return false, err
	}
	switch {
	case strings.HasPrefix(string(data), "populated 0\n"):
		return true, nil
	case strings.HasPrefix(string(data), "populated 1\n"):
		return false, nil
	default:
		return false, errors.New("unknown cgroup population")
	}
}

func killGroup(group *os.File) error {
	fd, err := syscall.Openat(int(group.Fd()), "cgroup.kill", syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "cgroup.kill")
	_, err = f.WriteString("1")
	return errors.Join(err, f.Close())
}

func (k nativeKernel) inspect(ctx context.Context, run ChromeRun) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, inode, err := k.group(run)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	if run.GroupInode != 0 && inode != run.GroupInode {
		return errors.New("Chrome cgroup identity changed")
	}
	empty, err := groupEmpty(dir)
	if err == nil && !empty {
		err = errors.New("Chrome cgroup is populated")
	}
	return err
}

func (k nativeKernel) drain(ctx context.Context, run ChromeRun, boot string, child *nativeChild, grace <-chan struct{}) error {
	dir, inode, err := k.group(run)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	if run.GroupInode != 0 && inode != run.GroupInode {
		return errors.New("Chrome cgroup identity changed")
	}
	empty, err := groupEmpty(dir)
	if err != nil || empty {
		return err
	}
	if run.GroupInode == 0 || boot != run.Binding.BootID {
		return errors.New("refusing to signal an unconfirmed Chrome cgroup")
	}
	if child != nil && child.pidfd >= 0 && grace != nil {
		if rc, err := C.signal_pidfd(C.int(child.pidfd), C.int(syscall.SIGTERM)); rc != 0 &&
			!errors.Is(err, syscall.ESRCH) {
			return errors.Join(err, killGroup(dir))
		}
		select {
		case <-child.done:
		case <-grace:
		case <-ctx.Done():
		}
	}
	// The leader can exit before its children. Kill the exact pinned scope
	// even when the graceful signal succeeded or its deadline just expired.
	if err := killGroup(dir); err != nil {
		return err
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if empty, err := groupEmpty(dir); err != nil || empty {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
