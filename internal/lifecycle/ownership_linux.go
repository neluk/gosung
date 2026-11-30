package lifecycle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Lock the dedicated directory inode. It exists before database creation, and
// there is no lock pathname to unlink or recreate independently of the directory.
type serviceOwnership struct {
	directory *os.File
	database  *os.File
	info      os.FileInfo
}

func acquireServiceOwnership(path string) (*serviceOwnership, error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%w: open database directory: %w", ErrServiceOwnership, err)
	}
	info, err := dir.Stat()
	if err == nil && (!info.IsDir() || !ownedByService(info) || info.Mode().Perm()&0022 != 0) {
		err = errors.New("database directory must be owned by the service user and protected from other writers")
	}
	if err == nil {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		_ = dir.Close()
		return nil, fmt.Errorf("%w: lock database directory: %w", ErrServiceOwnership, err)
	}
	owner := &serviceOwnership{directory: dir, info: info}
	if err := owner.verify(); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return owner, nil
}

func (o *serviceOwnership) verify() error {
	current, err := os.Stat(o.directory.Name())
	if err != nil {
		return fmt.Errorf("%w: check database directory: %w", ErrServiceOwnership, err)
	}
	if !os.SameFile(o.info, current) || !ownedByService(current) || current.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("%w: database directory changed", ErrServiceOwnership)
	}
	return nil
}

func ownedByService(info os.FileInfo) bool {
	return info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

func (o *serviceOwnership) lockDatabase(path string, create bool) (os.FileInfo, error) {
	flags := os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, fmt.Errorf("%w: open service database: %w", ErrStorage, err)
	}
	o.database = f
	file, err := serviceDatabaseFile(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(file, opened) {
		return nil, fmt.Errorf("%w: service database changed during open", ErrStorage)
	}
	// Linux flock locks are independent of SQLite's POSIX byte-range locks.
	// This also rejects another opener through an alias of the database inode.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, fmt.Errorf("%w: lock database inode: %w", ErrServiceOwnership, err)
	}
	return file, nil
}

func (o *serviceOwnership) close() error {
	var err error
	if o.database != nil {
		err = o.database.Close()
	}
	return errors.Join(err, o.directory.Close())
}

func serviceDatabaseFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect service database: %w", ErrStorage, err)
	}
	if !info.Mode().IsRegular() || !ownedByService(info) || info.Mode().Perm()&0077 != 0 ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, fmt.Errorf("%w: service database must be a private, singly linked regular file owned by the service user", ErrStorage)
	}
	return info, nil
}
