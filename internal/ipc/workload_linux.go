package ipc

import (
	"context"
	"net"

	"gosung/internal/lease"
	"gosung/internal/lifecycle"
)

type WorkloadStatus struct {
	RunID   string `json:"run_id"`
	Created bool   `json:"created"`
}

// ManagedWorkload is configured by trusted local hosting code. Registry
// credentials and the service transaction still govern every lease.
type ManagedWorkload interface {
	Launch(context.Context, lifecycle.WorkloadBinding) (WorkloadStatus, error)
	CheckLease(context.Context, uint32, lease.Request) error
	Revoke(context.Context, lease.Scope) error
	Quiesce(context.Context) error
}

type ProtectedListener interface {
	AcceptUnix() (*net.UnixConn, error)
	Close() error
}

type protectedListener struct{ *socket }

func (p protectedListener) Close() error { return p.close() }

// ListenSupervisorSocket uses the same protected publication as access.sock.
// The caller must own the directory for the lifetime of the listener.
func ListenSupervisorSocket(directory, name string, gid uint32) (ProtectedListener, error) {
	s, err := bindSocket(directory, name, 0660, gid)
	if err != nil {
		return nil, err
	}
	return protectedListener{s}, nil
}
