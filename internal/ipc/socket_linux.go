package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type socket struct {
	*net.UnixListener
	path string
	info os.FileInfo
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credentials *syscall.Ucred
	var failure error
	err = raw.Control(func(fd uintptr) {
		credentials, failure = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || failure != nil {
		return 0, errors.Join(err, failure)
	}
	if credentials == nil || credentials.Pid <= 0 || credentials.Uid == ^uint32(0) {
		return 0, errors.New("invalid Unix peer credentials")
	}
	return credentials.Uid, nil
}

func uidGID(info os.FileInfo) (uint32, uint32) {
	stat := info.Sys().(*syscall.Stat_t)
	return stat.Uid, stat.Gid
}

func protectedDirectory(dir string, owner uint32) (os.FileInfo, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	uid, _ := uidGID(info)
	if !info.IsDir() || uid != owner || info.Mode().Perm()&0027 != 0 || info.Mode().Perm()&0700 != 0700 {
		return nil, errors.New("runtime directory must be owned by gosung, owner-accessible and protected from other writers")
	}
	return info, nil
}

func lockDirectory(path string, accessGID uint32) (*os.File, error) {
	expected, err := protectedDirectory(path, uint32(os.Geteuid()))
	if err != nil {
		return nil, err
	}
	_, gid := uidGID(expected)
	if gid != accessGID || expected.Mode().Perm()&0010 == 0 {
		return nil, errors.New("runtime directory must grant search permission to the configured access group")
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat()
	if err == nil && !os.SameFile(opened, expected) {
		err = errors.New("runtime directory changed during open")
	}
	if err == nil {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		_ = dir.Close()
		return nil, fmt.Errorf("lock runtime directory: %w", err)
	}
	return dir, nil
}

func clearStaleSocket(path string, mode os.FileMode, gid uint32) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	uid, actualGID := uidGID(info)
	if info.Mode()&os.ModeSocket == 0 || uid != uint32(os.Geteuid()) || actualGID != gid || info.Mode().Perm() != mode {
		return fmt.Errorf("refuse to replace unexpected socket path %q", path)
	}
	conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("listener already active at %q", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("cannot verify stale socket %q: %w", path, err)
	}
	return removeSocket(path, info)
}

func removeSocket(path string, expected os.FileInfo) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(info, expected) {
		return fmt.Errorf("socket path %q changed", path)
	}
	return os.Remove(path)
}

func bindSocket(dir, name string, mode os.FileMode, gid uint32) (*socket, error) {
	path := filepath.Join(dir, name)
	if err := clearStaleSocket(path, mode, gid); err != nil {
		return nil, err
	}
	// Set ownership and mode in a private directory before publishing. Linux
	// resolves Unix socket paths by inode. Linking publishes without replacement.
	stage, err := os.MkdirTemp(dir, ".sock-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(stage)
	staged := filepath.Join(stage, "s")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: staged, Net: "unix"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	defer os.Remove(staged)
	info, err := prepareSocket(staged, mode, gid)
	if err == nil {
		err = os.Link(staged, path)
	}
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &socket{UnixListener: listener, path: path, info: info}, nil
}

func prepareSocket(path string, mode os.FileMode, gid uint32) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	_, currentGID := uidGID(info)
	if currentGID != gid {
		if err := os.Chown(path, -1, int(gid)); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return nil, err
	}
	return info, nil
}

func (s *socket) close() error {
	return errors.Join(s.UnixListener.Close(), removeSocket(s.path, s.info))
}
