//go:build linux && amd64

package inert

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"unicode/utf8"
)

const (
	supervisorStorePath = "/org/freedesktop/systemd1/unit/gosung2b2c1_2dsupervisor_2eservice"
	storeSignature      = "a(suuutuusu)"
)

type storeEntry struct {
	name               string
	mode, major, minor uint32
	inode              uint64
	rmajor, rminor     uint32
	path               string
	flags              uint32
}

// FileDescriptorStoreMax=1. Parse exactly one complete struct. The array
// length counts from the first aligned element, excluding the initial padding.
func parseProfileStore(r *busReader) (storeEntry, error) {
	size := int(r.word())
	r.align(8)
	if size == 0 || size > 16384 || size != len(r.data)-r.pos {
		return storeEntry{}, ErrUnverified
	}
	e := storeEntry{name: r.str(), mode: r.word(), major: r.word(), minor: r.word()}
	r.align(8)
	ino := r.take(8)
	if ino == nil {
		return storeEntry{}, ErrUnverified
	}
	e.inode = binary.LittleEndian.Uint64(ino)
	e.rmajor, e.rminor = r.word(), r.word()
	e.path, e.flags = r.str(), r.word()
	if !r.complete() || e.name != "profile" || !utf8.ValidString(e.path) {
		return storeEntry{}, ErrUnverified
	}
	return e, nil
}

func (b *queryBus) dumpProfile(path string) (storeEntry, error) {
	r, err := b.call(managerName, path, managerName+".Service", "DumpFileDescriptorStore", "", nil, nil, storeSignature)
	if err != nil {
		return storeEntry{}, err
	}
	return parseProfileStore(r)
}

// Linux dev_t splits both the major and minor numbers across two bit ranges.
func deviceParts(dev uint64) (uint32, uint32) {
	return uint32(dev>>8)&0xfff | uint32(dev>>32)&0xfffff000, uint32(dev)&0xff | uint32(dev>>12)&0xffffff00
}

func localProfileEntry(f *os.File, expected ExpectedTransfer, path string) (storeEntry, error) {
	if expected.Message.Kind != ProfileHandle || f == nil {
		return storeEntry{}, ErrUnverified
	}
	if err := VerifyProfileLock(f); err != nil {
		return storeEntry{}, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return storeEntry{}, err
	}
	if identity(st) != expected.Object || st.Mode != syscall.S_IFDIR|0700 || st.Uid != expected.ProfileUID || st.Gid != expected.ProfileGID || st.Rdev != 0 {
		return storeEntry{}, ErrUnverified
	}
	got, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return storeEntry{}, err
	}
	if got != path {
		return storeEntry{}, ErrUnverified
	}
	flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFL, 0)
	if e != 0 {
		return storeEntry{}, e
	}
	if flags&(syscall.O_ACCMODE|oPath) != syscall.O_RDONLY {
		return storeEntry{}, ErrUnverified
	}
	// systemd 255 explicitly removes RAW_O_LARGEFILE from F_GETFL when
	// encoding the tuple. On linux/amd64 the kernel bit is 0100000,
	// whereas syscall.O_LARGEFILE is zero. Compare every reported bit.
	const rawLargeFile = 0o100000
	major, minor := deviceParts(st.Dev)
	return storeEntry{name: "profile", mode: st.Mode, major: major, minor: minor, inode: st.Ino, path: path, flags: uint32(flags) &^ rawLargeFile}, nil
}

// This is a bounded metadata observation. The API has no OFD identifier,
// store revision, or lock/ownership fields. Only the retained local descriptor
// supplies ownership and flock evidence. There is no custody-release action.
func (b *queryBus) inspectProfile(pidfd, profile *os.File, want managerIdentity, unitPath string, transfer ExpectedTransfer, profilePath string) error {
	checkSupervisor := func() error {
		pid, err := livePID(pidfd)
		if err != nil || pid != os.Getpid() || uint32(pid) != want.MainPID {
			return ErrUnverified
		}
		id, err := b.identity(pidfd, true, unitPath)
		if err != nil {
			return err
		}
		if id != want {
			return ErrUnverified
		}
		return nil
	}
	if err := checkSupervisor(); err != nil {
		return err
	}
	local, err := localProfileEntry(profile, transfer, profilePath)
	if err != nil {
		return err
	}
	for i := 0; i < 2; i++ {
		// The manager can omit entries whose stat or F_GETFL failed.
		count, err := b.serviceUint(unitPath, "NFileDescriptorStore")
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("%w: manager reports %d stored descriptors", ErrUnverified, count)
		}
		stored, err := b.dumpProfile(unitPath)
		if err != nil {
			return err
		}
		if stored != local {
			return fmt.Errorf("%w: profile store metadata mismatch", ErrUnverified)
		}
	}
	after, err := localProfileEntry(profile, transfer, profilePath)
	if err != nil {
		return err
	}
	if after != local {
		return ErrUnverified
	}
	return checkSupervisor()
}

func (m *ManagedLaunch) inspectProfile(f *os.File, invocation string, e ExpectedTransfer) error {
	if m.role != supervisorRole {
		return ErrUnverified
	}
	b, err := openManager(managerEndpoint)
	if err != nil {
		return err
	}
	defer b.conn.Close()
	return b.inspectProfile(m.handles.pid, f, managerIdentity{supervisorRole.unit(), invocation, uint32(os.Getpid())}, supervisorStorePath, e, profileRoot+"/worker")
}
