//go:build linux && cgo

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/selkies"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "-h" || os.Args[1] == "--help") {
		usage()
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "gosung-chrome:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: gosung-chrome {serve|kill|adapter} -h")
}

func run(mode string, args []string) error {
	config := selkies.Config{}
	flags := flag.NewFlagSet("gosung-chrome "+mode, flag.ContinueOnError)
	var adapterUID, watchdogUID, gid, serverUID uint
	var op string
	if mode == "serve" || mode == "adapter" {
		flags.StringVar(&config.Scope.Member, "member", "", "fixed enrolled test Member")
		flags.StringVar(&config.Scope.Resource, "resource", "", "fixed enrolled resource")
		flags.StringVar(&config.Scope.Day, "day", "", "policy-local grant day")
		flags.StringVar(&config.SocketDir, "socket-dir", "", "protected Gosung runtime directory")
	}
	if mode == "serve" || mode == "kill" {
		flags.StringVar(&config.ContainerID, "container-id", "", "full immutable Docker container ID")
		flags.StringVar(&config.RunID, "run-id", "", "disposable cgroup ownership token")
	}
	switch mode {
	case "serve":
		flags.UintVar(&adapterUID, "adapter-uid", 0, "enrolled non-root adapter UID")
		flags.UintVar(&watchdogUID, "watchdog-uid", 0, "enrolled non-root watchdog UID")
		flags.UintVar(&gid, "access-gid", 0, "non-root Gosung access GID")
		flags.IntVar(&config.ContainerPID, "container-pid", 0, "verified initial container PID")
		flags.StringVar(&config.Watchdog, "watchdog", "", "absolute path to gosung-watchdog")
		flags.StringVar(&config.LaunchFIFO, "launch-fifo", "", "private one-shot FIFO")
		flags.StringVar(&config.CertFile, "cert", "", "disposable loopback TLS certificate")
		flags.StringVar(&config.KeyFile, "key", "", "disposable loopback TLS key")
		flags.StringVar(&config.PasswordFile, "credential", "", "private hex credential file")
		flags.StringVar(&config.ListenAddr, "listen", "127.0.0.1:0", "disposable loopback HTTPS listen address")
	case "adapter":
		flags.UintVar(&serverUID, "server-uid", 0, "expected Unix UID of the Gosung daemon")
		flags.StringVar(&op, "op", "", "scoped IPC operation: redeem or admit")
	case "kill":
	default:
		usage()
		return errors.New("unknown command")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	switch mode {
	case "serve":
		if gid == 0 || gid >= uint(^uint32(0)) || adapterUID >= uint(^uint32(0)) || watchdogUID >= uint(^uint32(0)) {
			return errors.New("invalid Linux process identities")
		}
		config.AdapterUID, config.WatchdogUID, config.GID = uint32(adapterUID), uint32(watchdogUID), uint32(gid)
		program, err := os.Executable()
		if err != nil {
			return err
		}
		config.Program = program
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		return selkies.Run(ctx, config)
	case "adapter":
		if os.Geteuid() == 0 || serverUID >= uint(^uint32(0)) {
			return errors.New("adapter requires an enrolled non-root identity and a valid Gosung UID")
		}
		response, err := ipc.AdapterRequest(context.Background(), config.SocketDir, uint32(serverUID), ipc.Operation(op), config.Scope)
		if err != nil {
			return err
		}
		if !response.OK || ipc.Operation(op) == ipc.Admit && (response.Admitted == nil || !*response.Admitted) {
			return errors.New("adapter authorization denied")
		}
		return json.NewEncoder(os.Stdout).Encode(response)
	case "kill":
		if os.Geteuid() != 0 {
			return errors.New("cgroup kill requires a trusted operator")
		}
		return selkies.Kill(config.RunID, config.ContainerID)
	}
	return lease.ErrInvalid
}
