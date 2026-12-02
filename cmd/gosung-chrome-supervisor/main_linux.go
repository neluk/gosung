//go:build linux && amd64 && cgo

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"gosung/internal/selkies"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gosung-chrome-supervisor:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 0 && args[0] == "workload" {
		flags := flag.NewFlagSet("workload", flag.ContinueOnError)
		profile := flags.String("profile", "", "disposable Chrome profile")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.Join(err, errors.New("invalid workload arguments"))
		}
		return selkies.ExecOfflineChrome(*profile)
	}
	var c selkies.NativeConfig
	flags := flag.NewFlagSet("gosung-chrome-supervisor", flag.ContinueOnError)
	flags.StringVar(&c.Member, "member", "", "member assigned to the synthetic profile")
	flags.StringVar(&c.Resource.ID, "resource", "", "exact enrolled resource ID")
	flags.StringVar(&c.Inventory, "inventory", "", "protected inventory directory")
	flags.StringVar(&c.RuntimeDir, "runtime-dir", "", "protected supervisor Unix socket directory")
	flags.StringVar(&c.Profile, "profile", "", "dedicated synthetic Chrome profile")
	flags.StringVar(&c.GosungDir, "gosung-dir", "", "protected Gosung access socket directory")
	flags.StringVar(&c.Watchdog, "watchdog", "", "root-controlled gosung-watchdog executable")
	flags.BoolVar(&c.Provision, "provision", false, "explicit one-time bootstrap for a fresh enrollment")
	ids := []struct {
		name, description string
		target            *uint32
	}{
		{"gosung-uid", "non-root Gosung service UID", &c.GosungUID},
		{"adapter-uid", "enrolled adapter UID", &c.Resource.AdapterUID},
		{"watchdog-uid", "enrolled watchdog UID", &c.Resource.WatchdogUID},
		{"control-gid", "dedicated Gosung-to-supervisor socket GID", &c.ControlGID},
		{"access-gid", "Gosung access socket GID", &c.AccessGID},
		{"workload-uid", "dedicated non-root workload UID", &c.WorkloadUID},
		{"workload-gid", "dedicated non-root workload GID", &c.WorkloadGID},
	}
	for _, id := range ids {
		flags.Func(id.name, id.description, func(value string) error {
			n, err := strconv.ParseUint(value, 10, 32)
			if err == nil {
				*id.target = uint32(n)
			}
			return err
		})
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.Join(err, errors.New("invalid supervisor arguments"))
	}
	var err error
	c.Program, err = os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return selkies.RunNativeSupervisor(ctx, c)
}
