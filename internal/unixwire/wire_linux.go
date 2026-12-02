// Package unixwire provides protected Linux Unix exchanges and strict framing.
package unixwire

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	Version          = 1
	DefaultDirectory = "/run/gosung"
	MaxFrameBytes    = 4096
	RequestTimeout   = 5 * time.Second
)

var (
	ErrFrameTooLarge = errors.New("IPC frame exceeds the size limit")
	ErrInvalid       = errors.New("invalid Unix IPC")
)

func ReadFrame(r io.Reader) ([]byte, error) {
	frame, err := bufio.NewReaderSize(r, MaxFrameBytes).ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, ErrFrameTooLarge
	}
	return frame, err
}

func EncodeFrame(value any) ([]byte, error) {
	out, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if len(out) >= MaxFrameBytes {
		return nil, ErrFrameTooLarge
	}
	return append(out, '\n'), nil
}

// Object decodes an exact-key JSON object. The default struct decoder accepts
// case-insensitive keys and last-wins duplicates, which are ambiguous on a wire.
func Object(frame []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(frame) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(frame))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return nil, false
		}
		fields[key] = value
	}
	if _, err := d.Token(); err != nil {
		return nil, false
	}
	_, err = d.Token()
	return fields, errors.Is(err, io.EOF)
}

func MatchesObject(value json.RawMessage, required []string, optional ...string) bool {
	fields, ok := Object(value)
	return ok && MatchesFields(fields, required, optional...)
}

func MatchesFields(fields map[string]json.RawMessage, required []string, optional ...string) bool {
	count := len(required)
	for _, name := range required {
		if _, exists := fields[name]; !exists {
			return false
		}
	}
	for _, name := range optional {
		if _, exists := fields[name]; exists {
			count++
		}
	}
	return len(fields) == count
}

func PeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credentials *syscall.Ucred
	var failure error
	err = raw.Control(func(fd uintptr) {
		credentials, failure = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || failure != nil {
		return 0, errors.Join(err, failure)
	}
	if credentials == nil || credentials.Pid <= 0 || credentials.Uid == ^uint32(0) {
		return 0, errors.New("invalid Unix peer credentials")
	}
	return credentials.Uid, nil
}

func UIDGID(info os.FileInfo) (uint32, uint32) {
	stat := info.Sys().(*syscall.Stat_t)
	return stat.Uid, stat.Gid
}

func ProtectedDirectory(dir string, owner uint32) (os.FileInfo, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	uid, _ := UIDGID(info)
	if !info.IsDir() || uid != owner || info.Mode().Perm()&0027 != 0 || info.Mode().Perm()&0700 != 0700 {
		return nil, errors.New("runtime directory must be owned by gosung, owner-accessible and protected from other writers")
	}
	return info, nil
}

// Exchange validates the pathname and authenticates the connected server UID
// before sending a bounded frame. The caller validates its operation payload.
func Exchange(ctx context.Context, directory, name string, mode os.FileMode, serverUID uint32, request any) ([]byte, error) {
	return ExchangeWithin(ctx, directory, name, mode, serverUID, request, RequestTimeout)
}

// ExchangeWithin permits a longer, still bounded exchange for trusted
// supervisor rundown, which includes a five-second contained cleanup budget.
func ExchangeWithin(ctx context.Context, directory, name string, mode os.FileMode, serverUID uint32,
	request any, timeout time.Duration,
) ([]byte, error) {
	path := filepath.Join(directory, name)
	if _, err := ProtectedDirectory(directory, serverUID); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			err = errors.Join(ErrInvalid, err)
		}
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	uid, _ := UIDGID(info)
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != mode || uid != serverUID {
		return nil, fmt.Errorf("%w: socket ownership or permissions", ErrInvalid)
	}
	frame, err := EncodeFrame(request)
	if err != nil {
		return nil, errors.Join(ErrInvalid, err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := net.Dialer{}
	channel, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	conn := channel.(*net.UnixConn)
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	peer, err := PeerUID(conn)
	if err != nil || peer != serverUID {
		return nil, fmt.Errorf("%w: socket peer UID did not match the expected Gosung UID", ErrInvalid)
	}
	_, writeErr := conn.Write(frame)
	reply, err := ReadFrame(conn)
	if err != nil {
		if errors.Is(err, ErrFrameTooLarge) || len(reply) != 0 {
			err = errors.Join(ErrInvalid, err)
		}
		return nil, errors.Join(writeErr, err)
	}
	if writeErr != nil {
		// A peer may send an early refusal before reading any data.
		fields, valid := Object(reply)
		if !valid || !bytes.Equal(fields["ok"], []byte("false")) {
			return nil, writeErr
		}
	}
	return reply, nil
}
