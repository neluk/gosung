//go:build linux && amd64

package inert

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	"gosung/internal/lease"
)

// Inventory preserves an existing authorization never issues one. Reopen is
// fenced by definition, and has neither an enroll nor a create fallback.
type Inventory struct {
	Run          Run
	Scope        lease.Scope
	WallDeadline time.Time
	BootDeadline time.Duration
	Consumed     bool
}

func (i Inventory) valid() bool {
	return i.Run.valid() && i.Scope.Valid() && i.Consumed &&
		!i.WallDeadline.IsZero() && i.BootDeadline > 0
}

func Provision(parent *os.File, i Inventory) error {
	if !i.valid() {
		return ErrUnverified
	}
	b, err := json.Marshal(i)
	if err != nil {
		return err
	}
	fd, err := syscall.Openat(int(parent.Fd()), "inventory.json",
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "inventory.json")
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return parent.Sync()
}

func Recover(parent *os.File, expected Run) (Inventory, error) {
	f, err := openAt(parent, "inventory.json", syscall.O_RDONLY|syscall.O_NONBLOCK, true)
	if err != nil {
		return Inventory{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return Inventory{}, ErrUnverified
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	var i Inventory
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &i) != nil || i.Run != expected || !i.valid() {
		return Inventory{}, ErrUnverified
	}
	encoded, err := json.Marshal(i)
	if err != nil || !bytes.Equal(encoded, b) {
		return Inventory{}, ErrUnverified
	}
	return i, nil
}
