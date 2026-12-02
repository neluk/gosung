package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"

	"gosung/internal/ipc"
)

func main() {
	directory := flag.String("socket-dir", ipc.DefaultDirectory, "protected Unix socket directory")
	uid := flag.Uint64("server-uid", 0, "expected Unix UID of the gosung daemon")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: sudo gosungctl [options] command [arguments]")
		flag.PrintDefaults()
		fmt.Fprintln(os.Stderr, "Commands: status, initialize, recover, issue-simulated MEMBER RESOURCE,")
		fmt.Fprintln(os.Stderr, "          enroll RESOURCE ADAPTER_UID WATCHDOG_UID, resource RESOURCE,")
		fmt.Fprintln(os.Stderr, "          revoke MEMBER RESOURCE YYYY-MM-DD, launch-workload MEMBER RESOURCE YYYY-MM-DD")
	}
	flag.Parse()
	request, err := command(flag.Args())
	if err != nil || *uid >= uint64(^uint32(0)) {
		flag.Usage()
		os.Exit(2)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "gosungctl requires root privileges. Invoke it with sudo.")
		os.Exit(1)
	}
	if err := run(*directory, uint32(*uid), request); err != nil {
		fmt.Fprintln(os.Stderr, "gosungctl:", err)
		os.Exit(1)
	}
}

func command(args []string) (ipc.Request, error) {
	r := ipc.Request{Version: ipc.Version}
	err := errors.New("unknown command or invalid arguments")
	if len(args) == 0 {
		return r, err
	}
	name, values := args[0], args[1:]
	switch name {
	case "status", "initialize", "recover":
		if len(values) == 0 {
			r.Operation = map[string]ipc.Operation{"status": ipc.ServiceStatus, "initialize": ipc.Initialize, "recover": ipc.Recover}[name]
			return r, nil
		}
	case "issue-simulated":
		if len(values) == 2 {
			r.Operation, r.Member, r.Resource = ipc.IssueSimulated, values[0], values[1]
			return r, nil
		}
	case "enroll":
		if len(values) == 3 {
			a, adapterErr := strconv.ParseUint(values[1], 10, 32)
			w, watchdogErr := strconv.ParseUint(values[2], 10, 32)
			if adapterErr == nil && watchdogErr == nil {
				adapter, watchdog := uint32(a), uint32(w)
				r.Operation, r.Resource, r.AdapterUID, r.WatchdogUID = ipc.EnrollResource, values[0], &adapter, &watchdog
				return r, nil
			}
		}
	case "resource":
		if len(values) == 1 {
			r.Operation, r.Resource = ipc.InspectResource, values[0]
			return r, nil
		}
	case "revoke", "launch-workload":
		if len(values) == 3 {
			r.Operation, r.Member, r.Resource, r.Day = ipc.RevokeSession, values[0], values[1], values[2]
			if name == "launch-workload" {
				r.Operation = ipc.LaunchWorkload
			}
			return r, nil
		}
	}
	return r, err
}

func run(directory string, serverUID uint32, request ipc.Request) error {
	reply, err := ipc.AdminRequest(context.Background(), directory, serverUID, request)
	if err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if err := out.Encode(reply); err != nil {
		return err
	}
	if !reply.OK {
		return fmt.Errorf("request rejected (%s)", reply.Error)
	}
	return nil
}
