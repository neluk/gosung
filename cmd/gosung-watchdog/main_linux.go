//go:build linux && cgo

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"gosung/internal/lease"
	"gosung/internal/leaseipc"
	"gosung/internal/watchdog"
)

func main() {
	dir := flag.String("socket-dir", leaseipc.DefaultDirectory, "protected Gosung socket directory")
	serverUID := flag.Uint64("server-uid", 0, "expected Unix UID of Gosung")
	member := flag.String("member", "", "authenticated member bound to the resource")
	resource := flag.String("resource", "", "enrolled resource identifier")
	day := flag.String("day", "", "policy-local session day (YYYY-MM-DD)")
	fd := flag.Int("enforcement-fd", -1, "inherited write end of the resource enforcement pipe")
	runID := flag.String("run-id", "", "native workload run token")
	generation := flag.String("generation", "", "bound Gosung lease generation")
	session := flag.String("session", "", "bound immutable redemption")
	boot := flag.String("boot", "", "bound host boot")
	flag.Parse()
	scope := lease.Scope{Member: *member, Resource: *resource, Day: *day}
	uid := os.Geteuid()
	if !scope.Valid() || *fd < 3 || *serverUID >= uint64(^uint32(0)) || uid <= 0 || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	file := os.NewFile(uintptr(*fd), "gosung-resource")
	pipe, err := watchdog.NewPipe(file)
	if err != nil {
		if file != nil {
			_ = file.Close()
		}
		fmt.Fprintln(os.Stderr, "gosung-watchdog:", err)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	config := watchdog.Config{Scope: scope, WatchdogUID: uint32(uid), RunID: *runID, Generation: *generation, Session: *session, BootID: *boot}
	client := leaseipc.Client{Directory: *dir, ServerUID: uint32(*serverUID)}
	if err := watchdog.Run(ctx, config, client, pipe); err != nil && !errors.Is(err, context.Canceled) {
		if *runID != "" && (errors.Is(err, lease.ErrDenied) || errors.Is(err, lease.ErrExpired)) {
			return
		}
		fmt.Fprintln(os.Stderr, "gosung-watchdog:", err)
		os.Exit(1)
	}
}
