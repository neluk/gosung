//go:build linux && amd64

package inert

import (
	"runtime"
	"syscall"
	"unsafe"
)

// Freeze the inert main's measured image before any role channel is used.
// TSYNC covers threads created by Go startup. The kernel can return the TID
// of an unsynchronizable thread as a positive result.
func lockInertImage() error {
	const deny = 0x00050000 | uint32(syscall.EPERM)
	code := []syscall.SockFilter{
		{Code: 0x20, K: 4}, // seccomp_data.arch
		{Code: 0x15, Jt: 1, K: 0xc000003e},
		{Code: 0x06, K: 0x80000000},
		{Code: 0x20, K: 0},                 // nr
		{Code: 0x45, Jf: 1, K: 0x40000000}, // x32
		{Code: 0x06, K: deny},
		{Code: 0x15, Jf: 1, K: syscall.SYS_EXECVE},
		{Code: 0x06, K: deny},
		{Code: 0x15, Jf: 1, K: 322}, // execveat
		{Code: 0x06, K: deny},
		{Code: 0x15, Jf: 1, K: 434}, // pidfd_open: use only the inherited or Unix peer pidfd
		{Code: 0x06, K: deny},
		{Code: 0x15, Jf: 1, K: 438}, // pidfd_getfd
		{Code: 0x06, K: deny},
		{Code: 0x15, Jf: 1, K: syscall.SYS_PTRACE},
		{Code: 0x06, K: deny},
		{Code: 0x15, Jf: 3, K: syscall.SYS_PRCTL},
		{Code: 0x20, K: 16}, // args[0]
		{Code: 0x15, Jf: 1, K: syscall.PR_SET_DUMPABLE},
		{Code: 0x06, K: deny},
		{Code: 0x06, K: 0x7fff0000},
	}
	prog := syscall.SockFprog{Len: uint16(len(code)), Filter: &code[0]}
	tid, _, errno := syscall.Syscall(317, 1, 1, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(code)
	if errno != 0 {
		return errno
	}
	if tid != 0 {
		return ErrUnverified
	}
	return nil
}
