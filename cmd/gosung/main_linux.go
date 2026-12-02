package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gosung/internal/clock"
	"gosung/internal/ipc"
	"gosung/internal/lease"
	"gosung/internal/lifecycle"
	"gosung/internal/policy"
)

func main() {
	db := flag.String("db", "", "path to the protected SQLite database")
	policyPath := flag.String("policy", "", "path to the policy YAML file")
	directory := flag.String("socket-dir", ipc.DefaultDirectory, "protected Unix socket directory")
	gid := flag.Uint64("access-gid", uint64(^uint32(0)), "numeric group ID for the access socket")
	duration := flag.Duration("lease-duration", lease.MaxDuration, "maximum authorization lease lifetime")
	renewal := flag.Duration("lease-renewal", lease.MaxRenewal, "watchdog renewal interval")
	provision := flag.Bool("provision", false, "explicitly create a new database and start locked")
	flag.Parse()
	timing := lease.Timing{Duration: *duration, Renewal: *renewal}
	if !timing.Valid() || *db == "" || *policyPath == "" || *gid >= uint64(^uint32(0)) || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := serve(*db, *policyPath, *directory, uint32(*gid), *provision, timing); err != nil {
		fmt.Fprintln(os.Stderr, "gosung:", err)
		os.Exit(1)
	}
}

func serve(dbPath, policyPath, directory string, gid uint32, provision bool, timing lease.Timing) error {
	data, err := os.ReadFile(policyPath)
	if err != nil {
		return err
	}
	p, err := policy.ParseYAML(data)
	if err != nil {
		return err
	}
	signals, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var service *lifecycle.Service
	if provision {
		service, err = lifecycle.CreateService(dbPath, p)
	} else {
		service, err = lifecycle.OpenServiceWithBootRecovery(signals, dbPath, p, clock.Native{}, clock.Timesyncd{}, nil)
	}
	if service == nil {
		if signals.Err() != nil && errors.Is(err, signals.Err()) {
			return nil
		}
		return err
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gosung startup locked:", err)
	}
	server, err := ipc.ListenWithTiming(service, directory, gid, timing)
	if err != nil {
		return errors.Join(err, service.Close())
	}
	select {
	case <-signals.Done():
	case err = <-server.Errors():
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return errors.Join(err, server.Shutdown(ctx))
}
