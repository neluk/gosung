//go:build linux && cgo

package watchdog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"

	"gosung/internal/clock"
	"gosung/internal/lease"
	"gosung/internal/unixwire"
)

const maxPermitFrame = unixwire.MaxFrameBytes

type Pipe struct {
	file *os.File
	fd   int
}

// NewPipe accepts a dedicated anonymous pipe writer inherited from the
// trusted resource supervisor. No other process may retain a write end.
func NewPipe(file *os.File) (*Pipe, error) {
	if file == nil {
		return nil, lease.ErrInvalid
	}
	fd := file.Fd()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 || !strings.HasPrefix(target, "pipe:[") {
		return nil, errors.New("enforcement requires an inherited anonymous pipe")
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_ACCMODE != syscall.O_WRONLY {
		return nil, errors.New("enforcement requires the pipe write end")
	}
	syscall.CloseOnExec(int(fd))
	if err := syscall.SetNonblock(int(fd), true); err != nil {
		return nil, err
	}
	return &Pipe{file: file, fd: int(fd)}, nil
}

func (p *Pipe) Authorize(permit lease.Permit) error {
	frame, err := json.Marshal(permit)
	if err != nil {
		return err
	}
	if len(frame) >= maxPermitFrame {
		return lease.ErrInvalid
	}
	frame = append(frame, '\n')
	n, err := syscall.Write(p.fd, frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

func (p *Pipe) Close() error { return p.file.Close() }

// Gate belongs to the independent resource process. Use Allowed before each
// authorized action and Done to revoke already-running work. A stopped Gate
// is terminal. Replace it only through the trusted resource supervisor.
type Gate struct {
	config       Config
	observations observer
	at           alarmAt

	mu      sync.Mutex
	timer   alarm
	permit  lease.Permit
	running bool
	stopped bool
	done    chan struct{}
	first   chan struct{}
}

func NewGate(config Config) (*Gate, error) {
	return newGate(config, clock.Native{}, nativeAlarm)
}

func newGate(config Config, source clock.Source, at alarmAt) (*Gate, error) {
	if !config.valid() {
		return nil, lease.ErrInvalid
	}
	return &Gate{config: config, observations: observer{source: source}, at: at, done: make(chan struct{}), first: make(chan struct{})}, nil
}

func (g *Gate) FirstPermit() <-chan struct{} { return g.first }

func (g *Gate) Revoke() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.revokeLocked()
}

func (g *Gate) Done() <-chan struct{} { return g.done }

func (g *Gate) revokeLocked() {
	if !g.stopped {
		g.stopped = true
		close(g.done)
	}
}

func (g *Gate) Allowed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped || g.permit.Generation == "" {
		return false
	}
	now, err := g.observations.observe()
	if err != nil || triggered(g.timer) || !g.permit.Live(g.config.Scope, g.config.WatchdogUID, now) {
		g.revokeLocked()
		return false
	}
	return true
}

func (g *Gate) accept(permit lease.Permit) (alarm, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return nil, lease.ErrExpired
	}
	now, err := g.observations.observe()
	if err != nil {
		return nil, err
	}
	if !g.config.matches(permit) || !permit.Live(g.config.Scope, g.config.WatchdogUID, now) {
		return nil, lease.ErrInvalid
	}
	if g.permit.Generation != "" {
		if triggered(g.timer) || !g.permit.Live(g.config.Scope, g.config.WatchdogUID, now) {
			return nil, lease.ErrExpired
		}
		if !permit.Follows(g.permit) {
			return nil, lease.ErrInvalid
		}
	}
	timer, err := g.at(permit.Deadline(), permit.WallEnd)
	if err != nil {
		return nil, err
	}
	if g.permit.Generation == "" {
		close(g.first)
	}
	g.permit, g.timer = permit, timer
	return timer, nil
}

// Run reads the private enforcement channel while independently monitoring
// expiry. EOF, a malformed update or an invalid clock is terminal.
func (g *Gate) Run(ctx context.Context, reader io.ReadCloser) error {
	if reader == nil {
		g.mu.Lock()
		g.revokeLocked()
		g.mu.Unlock()
		return lease.ErrInvalid
	}
	defer reader.Close()
	g.mu.Lock()
	if g.running || g.stopped {
		g.revokeLocked()
		g.mu.Unlock()
		return lease.ErrInvalid
	}
	g.running = true
	g.mu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() {
		g.mu.Lock()
		g.revokeLocked()
		g.mu.Unlock()
	}()
	type update struct {
		permit lease.Permit
		err    error
	}
	updates := make(chan update)
	go func() {
		buffer := bufio.NewReaderSize(reader, maxPermitFrame)
		for {
			p, err := readPermit(buffer)
			select {
			case updates <- update{permit: p, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var expiry alarm
	defer func() { stop(expiry) }()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-g.Done():
			return lease.ErrExpired
		case <-done(expiry):
			return lease.ErrExpired
		case message := <-updates:
			if message.err != nil {
				return message.err
			}
			next, err := g.accept(message.permit)
			if err != nil {
				return err
			}
			stop(expiry)
			expiry = next
		}
	}
}

func readPermit(reader *bufio.Reader) (lease.Permit, error) {
	var permit lease.Permit
	frame, err := reader.ReadSlice('\n')
	if err != nil {
		return permit, err
	}
	fields, ok := unixwire.Object(frame)
	if !ok || !unixwire.MatchesFields(fields, []string{
		"scope", "nonce", "generation", "session", "watchdog_uid", "boot_id", "issued_boot_ns",
		"expires_boot_ns", "session_end_boot_ns", "session_wall_end", "renewal_ns", "requested_boot_ns",
	}, "run_id") || !unixwire.MatchesObject(fields["scope"], []string{"member", "resource", "day"}) {
		return lease.Permit{}, lease.ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&permit); err != nil {
		return lease.Permit{}, errors.Join(lease.ErrInvalid, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return lease.Permit{}, lease.ErrInvalid
	}
	return permit, nil
}
