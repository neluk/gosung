//go:build linux && amd64

package inert

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"gosung/internal/lease"
)

// Disposable owns only a fresh process-local fixture. It never imports a
// deletion claim from an installed, older or externally provisioned tree.
// Native unit, process, mount, namespace and open-handle claims are not
// supported by this deletion path.
type trackedProcess struct {
	evidence Process
	handle   *os.File
}

type Disposable struct {
	processes          []trackedProcess
	mu                 sync.Mutex
	parent             *os.File
	parentPath         string
	parentPin, rootPin Identity
	name               string
	run                Run
	claim              []byte
	archivePin         Identity
	archiveDigest      [32]byte
}

type entry struct {
	Name     string
	ID       Identity
	Mode     uint32
	UID, GID uint32
	Digest   [32]byte
}

type archive struct {
	Processes    []Process
	Run          Run
	Parent, Root Identity
	Fixture      string
	Entries      []entry
}

func NewDisposable(parentPath string, run Run) (*Disposable, error) {
	if !run.valid() || !filepath.IsAbs(parentPath) || filepath.Clean(parentPath) != parentPath || parentPath == "/" {
		return nil, ErrUnverified
	}
	parent, err := absoluteDir(parentPath)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(parent.Fd()), &st); err != nil || st.Uid != uint32(os.Geteuid()) ||
		st.Uid == 0 || st.Mode&0777 != 0700 {
		parent.Close()
		return nil, ErrUnverified
	}
	name := "fixture-" + lease.NewToken()
	if err := syscall.Mkdirat(int(parent.Fd()), name, 0700); err != nil {
		parent.Close()
		return nil, err
	}
	root, err := openAt(parent, name, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		parent.Close()
		return nil, err
	}
	defer root.Close()
	pin, err := fileIdentity(root)
	if err != nil {
		parent.Close()
		return nil, err
	}
	return &Disposable{parent: parent, parentPath: parentPath, parentPin: identity(st),
		rootPin: pin, name: name, run: run}, nil
}

func absoluteDir(path string) (*os.File, error) {
	root, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openAt(root, strings.TrimPrefix(path, "/"), syscall.O_RDONLY|syscall.O_DIRECTORY, false)
}

func (d *Disposable) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	for _, process := range d.processes {
		err = errors.Join(err, process.handle.Close())
	}
	return errors.Join(err, d.parent.Close())
}

// Track registers a process started by the fixture owner before it may use
// fixture resources. The stable handle is retained until teardown.
func (d *Disposable) Track(handle *os.File, expected Process) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.claim != nil || !d.run.valid() {
		return ErrUnverified
	}
	actual, err := ObserveProcess(handle)
	if err != nil || actual != expected {
		return ErrUnverified
	}
	retained, err := dup(handle)
	if err != nil {
		return err
	}
	d.processes = append(d.processes, trackedProcess{actual, retained})
	return nil
}

func (d *Disposable) terminalProcesses() ([]Process, error) {
	var verified []Process
	for _, process := range d.processes {
		exited, err := pollExit(process.handle)
		if err != nil || !exited {
			return nil, ErrUnverified
		}
		verified = append(verified, process.evidence)
	}
	return verified, nil
}
func (d *Disposable) Path() string { return filepath.Join(d.parentPath, d.name) }

func (d *Disposable) root() (*os.File, error) {
	reopened, err := absoluteDir(d.parentPath)
	if err != nil {
		return nil, err
	}
	defer reopened.Close()
	var ps syscall.Stat_t
	if syscall.Fstat(int(reopened.Fd()), &ps) != nil || ps.Mode != syscall.S_IFDIR|0700 ||
		ps.Uid != uint32(os.Geteuid()) {
		return nil, ErrUnverified
	}
	current, err := fileIdentity(reopened)
	if err != nil || current != d.parentPin || !d.run.valid() {
		return nil, ErrUnverified
	}
	root, err := openAt(d.parent, d.name, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
	if err != nil {
		return nil, err
	}
	var rs syscall.Stat_t
	if syscall.Fstat(int(root.Fd()), &rs) != nil || rs.Mode != syscall.S_IFDIR|0700 ||
		rs.Uid != uint32(os.Geteuid()) || identity(rs) != d.rootPin {
		root.Close()
		return nil, ErrUnverified
	}
	return root, nil
}

// Seal approves the exact expected disposable inventory and fsyncs its
// archive outside the fixture. Synthetic content is hashed, not exported.
func (d *Disposable) Seal(names []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.claim != nil {
		return ErrUnverified
	}
	root, err := d.root()
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := scan(root)
	if err != nil {
		return err
	}
	desired := append([]string(nil), names...)
	sort.Strings(desired)
	if len(entries) != len(desired) {
		return ErrUnverified
	}
	for i := range entries {
		if entries[i].Name != desired[i] {
			return fmt.Errorf("%w: unexpected inventory name %q", ErrUnverified, entries[i].Name)
		}
	}
	processes, err := d.terminalProcesses()
	if err != nil {
		return err
	}
	if err := verifyLocalHolders(root, d.rootPin, entries); err != nil {
		return err
	}
	data, err := json.Marshal(archive{processes, d.run, d.parentPin, d.rootPin, d.name, entries})
	if err != nil {
		return err
	}
	fd, err := syscall.Openat(int(d.parent.Fd()), d.name+".archive.json",
		syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_WRONLY|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "cleanup-archive")
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), d.parent.Sync()); err != nil {
		return err
	}
	if d.archivePin, err = fileIdentity(f); err != nil {
		return err
	}
	d.claim, d.archiveDigest = data, sha256.Sum256(data)
	return nil
}

// Erase revalidates all applicable observations for a closed local fixture.
// Native fixtures require a separate trusted lifetime/namespace observer and
// cannot be constructed by this API.
func (d *Disposable) Erase(expected Run) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if expected != d.run || d.claim == nil {
		return ErrUnverified
	}
	root, err := d.root()
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := scan(root)
	if err != nil {
		return err
	}
	processes, err := d.terminalProcesses()
	if err != nil {
		return err
	}
	if err := verifyLocalHolders(root, d.rootPin, entries); err != nil {
		return err
	}
	data, err := json.Marshal(archive{processes, d.run, d.parentPin, d.rootPin, d.name, entries})
	if err != nil || !bytes.Equal(data, d.claim) {
		return ErrUnverified
	}
	if err := d.verifyArchive(); err != nil {
		return err
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		parent, err := openParent(root, e.Name)
		if err != nil {
			return err
		}
		name := filepath.Base(e.Name)
		err = removeEntry(parent, name, e)
		parent.Close()
		if err != nil {
			return err
		}
	}
	check, err := d.root()
	if err != nil {
		return err
	}
	check.Close()
	if err := unlink(d.parent, d.name, true); err != nil {
		return err
	}
	d.claim = nil
	return d.parent.Sync()
}

func (d *Disposable) verifyArchive() error {
	f, err := openAt(d.parent, d.name+".archive.json", syscall.O_RDONLY|syscall.O_NONBLOCK, true)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode() != 0600 || info.Size() != int64(len(d.claim)) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 ||
		identity(*info.Sys().(*syscall.Stat_t)) != d.archivePin {
		return ErrUnverified
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(d.claim))+1))
	if err != nil || sha256.Sum256(data) != d.archiveDigest {
		return ErrUnverified
	}
	return nil
}

func scan(root *os.File) ([]entry, error) {
	var entries []entry
	var walk func(*os.File, string, int) error
	walk = func(dir *os.File, prefix string, depth int) error {
		if depth > 16 {
			return ErrUnverified
		}
		// Open a separate directory description for each scan.
		stream, err := openAt(dir, ".", syscall.O_RDONLY|syscall.O_DIRECTORY, true)
		if err != nil {
			return err
		}
		defer stream.Close()
		names, err := stream.ReadDir(257)
		if err != nil && err != io.EOF {
			return err
		}
		for _, item := range names {
			if len(entries) >= 256 {
				return ErrUnverified
			}
			name := item.Name()
			e, err := observeEntry(dir, name, prefix+name)
			if err != nil {
				return err
			}
			entries = append(entries, e)
			if e.Mode&syscall.S_IFMT == syscall.S_IFDIR {
				child, err := openAt(dir, name, syscall.O_RDONLY|syscall.O_DIRECTORY, true)
				if err != nil {
					return err
				}
				id, err := fileIdentity(child)
				if err == nil && id != e.ID {
					err = ErrUnverified
				}
				if err == nil {
					err = walk(child, prefix+name+"/", depth+1)
				}
				child.Close()
				if err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(root, "", 0); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}

func observeEntry(parent *os.File, name, relative string) (entry, error) {
	pin, err := openAt(parent, name, oPath, true)
	if err != nil {
		return entry{}, err
	}
	defer pin.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(pin.Fd()), &st); err != nil || st.Uid != uint32(os.Geteuid()) ||
		st.Mode&07022 != 0 {
		return entry{}, ErrUnverified
	}
	e := entry{Name: relative, ID: identity(st), Mode: st.Mode, UID: st.Uid, GID: st.Gid}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		return e, nil
	case syscall.S_IFREG:
		if st.Nlink != 1 || st.Size < 0 || st.Size > 1<<20 {
			return entry{}, ErrUnverified
		}
	default:
		return entry{}, ErrUnverified
	}
	f, err := openAt(parent, name, syscall.O_RDONLY|syscall.O_NONBLOCK, true)
	if err != nil {
		return entry{}, err
	}
	defer f.Close()
	id, err := fileIdentity(f)
	if err != nil || id != e.ID {
		return entry{}, ErrUnverified
	}
	b, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if err != nil || int64(len(b)) != st.Size {
		return entry{}, ErrUnverified
	}
	e.Digest = sha256.Sum256(b)
	return e, nil
}

func openParent(root *os.File, relative string) (*os.File, error) {
	return openAt(root, filepath.Dir(relative), syscall.O_RDONLY|syscall.O_DIRECTORY, true)
}

func removeEntry(parent *os.File, name string, expected entry) error {
	got, err := observeEntry(parent, name, expected.Name)
	if err != nil || got != expected {
		return ErrUnverified
	}
	return unlink(parent, name, expected.Mode&syscall.S_IFMT == syscall.S_IFDIR)
}

func unlink(parent *os.File, name string, directory bool) error {
	if !directory {
		return syscall.Unlinkat(int(parent.Fd()), name)
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	const atRemoveDir = 0x200
	_, _, errno := syscall.Syscall(syscall.SYS_UNLINKAT, parent.Fd(), uintptr(unsafe.Pointer(p)), atRemoveDir)
	if errno != 0 {
		return errno
	}
	return nil
}

// verifyLocalHolders checks the sole process that can retain an untracked
// handle in this process-local fixture. Native objects and exported handles
// have no eligible cleanup path here.
func verifyLocalHolders(root *os.File, rootID Identity, entries []entry) error {
	objects := map[Identity]bool{rootID: true}
	for _, e := range entries {
		objects[e.ID] = true
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, fd := range fds {
		n, err := strconv.ParseUint(fd.Name(), 10, 64)
		if err != nil {
			return ErrUnverified
		}
		if uintptr(n) == root.Fd() {
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Stat("/proc/self/fd/"+fd.Name(), &st); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				continue
			} // the enumeration fd is closed
			return err
		}
		if objects[identity(st)] {
			return ErrUnverified
		}
	}
	return nil
}
