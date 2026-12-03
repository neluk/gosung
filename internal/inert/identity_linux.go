//go:build linux && amd64

// Package inert exercises the native lifecycle boundaries without launching a
// browser or changing the current Gosung authorization entry point.
package inert

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"gosung/internal/clock"
	"gosung/internal/lease"
)

var ErrUnverified = errors.New("inert fixture evidence is incomplete or inconsistent")

type Identity struct {
	Device uint64
	Inode  uint64
}

func identity(stat syscall.Stat_t) Identity { return Identity{stat.Dev, stat.Ino} }

func fileIdentity(f *os.File) (Identity, error) {
	if f == nil {
		return Identity{}, ErrUnverified
	}
	var st syscall.Stat_t
	err := syscall.Fstat(int(f.Fd()), &st)
	return identity(st), err
}

type Run struct {
	Boot, ID, Invocation, Generation string
}

func (r Run) valid() bool {
	boot, err := (clock.Native{}).BootID()
	return err == nil && r.Boot == boot && clock.ValidBootID(r.Boot) &&
		lease.ValidToken(r.ID) && lease.ValidToken(r.Invocation) && lease.ValidToken(r.Generation)
}

// RuntimeStatus checks the post-exec credentials and all five host capability
// sets, including the bounding set. It returns only the credential evidence.
func RuntimeStatus(uid, gid uint32) (string, error) {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "", err
	}
	return verifyStatus(string(raw), uid, gid)
}

func verifyStatus(status string, uid, gid uint32) (string, error) {
	expected := map[string]string{
		"Uid": ids(uid), "Gid": ids(gid), "Groups": "", "NoNewPrivs": "1", "Seccomp": "2",
		"CapEff": "0000000000000000", "CapPrm": "0000000000000000",
		"CapInh": "0000000000000000", "CapAmb": "0000000000000000", "CapBnd": "0000000000000000",
	}
	var evidence strings.Builder
	for _, line := range strings.Split(status, "\n") {
		name, value, found := strings.Cut(line, ":")
		want, tracked := expected[name]
		if !found || !tracked {
			continue
		}
		if strings.Join(strings.Fields(value), " ") != want {
			return "", fmt.Errorf("%w: %s", ErrUnverified, name)
		}
		delete(expected, name)
		fmt.Fprintln(&evidence, strings.TrimSpace(line))
	}
	if uid == 0 || gid == 0 || len(expected) != 0 {
		return "", ErrUnverified
	}
	return evidence.String(), nil
}

func ids(id uint32) string {
	s := strconv.FormatUint(uint64(id), 10)
	return strings.Join([]string{s, s, s, s}, " ")
}
