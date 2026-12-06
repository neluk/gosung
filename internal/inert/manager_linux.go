//go:build linux && amd64

package inert

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The fixed unit's verifier uses a protected read-only system-bus endpoint.
// The host inspection test queries the existing ordinary system bus directly.
const managerEndpoint = "/run/gosung-phase2b2c3/manager-ro.sock"
const busName = "org.freedesktop.DBus"
const managerName = "org.freedesktop.systemd1"

type managerIdentity struct {
	Unit, Invocation string
	MainPID          uint32
}

// D-Bus v1 little-endian subset for fixed read-only queries. Reject unknown
// encodings, excessive lengths and unrelated replies; one outstanding call.
type busBytes []byte

func (b *busBytes) align(n int) {
	for len(*b)%n != 0 {
		*b = append(*b, 0)
	}
}
func (b *busBytes) word(v uint32) { b.align(4); *b = binary.LittleEndian.AppendUint32(*b, v) }
func (b *busBytes) str(s string)  { b.word(uint32(len(s))); *b = append(*b, s...); *b = append(*b, 0) }
func (b *busBytes) sig(s string) {
	*b = append(*b, byte(len(s)))
	*b = append(*b, s...)
	*b = append(*b, 0)
}

type busReader struct {
	data []byte
	pos  int
	bad  bool
}

func (r *busReader) take(n int) []byte {
	if n < 0 || n > len(r.data)-r.pos {
		r.bad = true
		return nil
	}
	v := r.data[r.pos : r.pos+n]
	r.pos += n
	return v
}
func (r *busReader) align(n int) {
	for _, pad := range r.take((n - r.pos%n) % n) {
		if pad != 0 {
			r.bad = true
		}
	}
}
func (r *busReader) octet() byte {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}
func (r *busReader) word() uint32 {
	r.align(4)
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}
func (r *busReader) stringOf(n int) string {
	b := r.take(n)
	if r.octet() != 0 || strings.IndexByte(string(b), 0) >= 0 {
		r.bad = true
	}
	return string(b)
}
func (r *busReader) str() string    { return r.stringOf(int(r.word())) }
func (r *busReader) sig() string    { return r.stringOf(int(r.octet())) }
func (r *busReader) complete() bool { return !r.bad && r.pos == len(r.data) }

type queryBus struct {
	conn    *net.UnixConn
	reader  *bufio.Reader
	serial  uint32
	unique  string
	manager string
}

func (b *queryBus) auth() error {
	uid := hex.EncodeToString([]byte(strconv.Itoa(os.Geteuid())))
	for _, step := range []struct{ request, want string }{{"\x00AUTH EXTERNAL " + uid, "OK "}, {"NEGOTIATE_UNIX_FD", "AGREE_UNIX_FD"}} {
		if _, err := io.WriteString(b.conn, step.request+"\r\n"); err != nil {
			return err
		}
		line, err := b.reader.ReadSlice('\n')
		if err != nil || !strings.HasSuffix(string(line), "\r\n") {
			return ErrUnverified
		}
		value := strings.TrimSuffix(string(line), "\r\n")
		if step.want == "OK " {
			guid, err := hex.DecodeString(strings.TrimPrefix(value, "OK "))
			if !strings.HasPrefix(value, "OK ") || err != nil || len(guid) != 16 {
				return ErrUnverified
			}
		} else if value != step.want {
			return ErrUnverified
		}
	}
	_, err := io.WriteString(b.conn, "BEGIN\r\n")
	return err
}
func (b *queryBus) call(dest, path, iface, method, signature string, body busBytes, fd *os.File, want string) (*busReader, error) {
	if err := b.conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, err
	}
	b.serial++
	var fields busBytes
	field := func(id byte, typ, value string) {
		fields.align(8)
		fields = append(fields, id)
		fields.sig(typ)
		if typ == "g" {
			fields.sig(value)
		} else {
			fields.str(value)
		}
	}
	field(1, "o", path)
	field(2, "s", iface)
	field(3, "s", method)
	field(6, "s", dest)
	if signature != "" {
		field(8, "g", signature)
	}
	var rights []byte
	if fd != nil {
		fields.align(8)
		fields = append(fields, 9)
		fields.sig("u")
		fields.word(1)
		rights = syscall.UnixRights(int(fd.Fd()))
	}
	// NO_AUTO_START; interactive authorization is never requested.
	packet := busBytes{'l', 1, 2, 1}
	packet.word(uint32(len(body)))
	packet.word(b.serial)
	packet.word(uint32(len(fields)))
	packet = append(packet, fields...)
	packet.align(8)
	packet = append(packet, body...)
	n, m, err := b.conn.WriteMsgUnix(packet, rights, nil)
	if err != nil {
		return nil, err
	}
	if n != len(packet) || m != len(rights) {
		return nil, io.ErrShortWrite
	}
	for i := 0; i < 8; i++ {
		var header [16]byte
		if _, err = io.ReadFull(b.reader, header[:]); err != nil {
			return nil, err
		}
		if header[0] != 'l' || header[3] != 1 {
			return nil, ErrUnverified
		}
		size := binary.LittleEndian.Uint32(header[4:])
		hlen := binary.LittleEndian.Uint32(header[12:])
		if size > 16384 || hlen > 4096 {
			return nil, ErrUnverified
		}
		data := make([]byte, (hlen+7)&^7+size)
		if _, err = io.ReadFull(b.reader, data); err != nil {
			return nil, err
		}
		if header[1] == 4 {
			continue
		} // e.g. NameAcquired following Hello
		var replySerial uint32
		values := map[byte]string{}
		h := busReader{data: data[:hlen]}
		for h.pos < len(h.data) && !h.bad {
			h.align(8)
			key := h.octet()
			kind := h.sig()
			if _, dup := values[key]; dup {
				return nil, ErrUnverified
			}
			// Reply serial, destination, sender, signature and descriptor count
			// have fixed variant types in the D-Bus wire protocol.
			switch key {
			case 5, 9:
				if kind != "u" {
					return nil, ErrUnverified
				}
			case 4, 6, 7:
				if kind != "s" {
					return nil, ErrUnverified
				}
			case 8:
				if kind != "g" {
					return nil, ErrUnverified
				}
			}
			switch kind {
			case "s", "o":
				values[key] = h.str()
			case "g":
				values[key] = h.sig()
			case "u":
				v := h.word()
				values[key] = ""
				if key == 5 {
					replySerial = v
				}
				if key == 9 && v != 0 {
					return nil, ErrUnverified
				}
			default:
				return nil, ErrUnverified
			}
		}
		expectedSender := dest
		if dest == managerName {
			expectedSender = b.manager
		}
		if !h.complete() || replySerial != b.serial || values[7] != expectedSender || (b.unique != "" && values[6] != b.unique) {
			return nil, ErrUnverified
		}
		if header[1] == 3 {
			return nil, fmt.Errorf("read-only manager query %s: %s", method, values[4])
		}
		if header[1] != 2 || values[8] != want {
			return nil, ErrUnverified
		}
		return &busReader{data: data[(hlen+7)&^7:]}, nil
	}
	return nil, ErrUnverified
}
func openManager(endpoint string) (_ *queryBus, errOut error) {
	conn, err := net.DialTimeout("unix", endpoint, 500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer func() {
		if errOut != nil {
			conn.Close()
		}
	}()
	if err = conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, err
	}
	b := queryBus{conn: conn.(*net.UnixConn), reader: bufio.NewReaderSize(conn, 4096)}
	if err = b.auth(); err != nil {
		return nil, err
	}
	const busPath = "/org/freedesktop/DBus"
	r, err := b.call(busName, busPath, busName, "Hello", "", nil, nil, "s")
	if err != nil {
		return nil, err
	}
	b.unique = r.str()
	if !r.complete() || !strings.HasPrefix(b.unique, ":") {
		return nil, ErrUnverified
	}
	var body busBytes
	body.str(managerName)
	r, err = b.call(busName, busPath, busName, "GetNameOwner", "s", body, nil, "s")
	if err != nil {
		return nil, err
	}
	owner := r.str()
	if !r.complete() || !strings.HasPrefix(owner, ":") {
		return nil, ErrUnverified
	}
	b.manager = owner
	return &b, nil
}

func lookupManager(endpoint string, pidfd *os.File, service bool) (managerIdentity, error) {
	if !isPIDFD(pidfd) {
		return managerIdentity{}, ErrUnverified
	}
	b, err := openManager(endpoint)
	if err != nil {
		return managerIdentity{}, err
	}
	defer b.conn.Close()
	return b.identity(pidfd, service, "")
}

// Keep the same authenticated bus connection and unique manager owner across
// all calls in an inspection. call checks the sender of every reply.
func (b *queryBus) identity(pidfd *os.File, service bool, expectedPath string) (managerIdentity, error) {
	var id managerIdentity
	var body busBytes
	body.word(0)
	r, err := b.call(managerName, "/org/freedesktop/systemd1", managerName+".Manager", "GetUnitByPIDFD", "h", body, pidfd, "osay")
	if err != nil {
		return id, err
	}
	unitPath := r.str()
	id.Unit = r.str()
	if r.word() != 16 {
		return id, ErrUnverified
	}
	id.Invocation = hex.EncodeToString(r.take(16))
	if !r.complete() || (expectedPath != "" && unitPath != expectedPath) || id.Invocation == strings.Repeat("0", 32) || !strings.HasPrefix(unitPath, "/org/freedesktop/systemd1/unit/") {
		return id, ErrUnverified
	}
	if service {
		if !strings.HasSuffix(id.Unit, ".service") {
			return id, errors.New("pidfd is outside a service")
		}
		id.MainPID, err = b.serviceUint(unitPath, "MainPID")
		if err != nil {
			return id, err
		}
		if id.MainPID <= 1 {
			return id, ErrUnverified
		}
	}
	return id, nil
}

func (b *queryBus) serviceUint(path, property string) (uint32, error) {
	var body busBytes
	body.str(managerName + ".Service")
	body.str(property)
	r, err := b.call(managerName, path, "org.freedesktop.DBus.Properties", "Get", "ss", body, nil, "v")
	if err != nil {
		return 0, err
	}
	if r.sig() != "u" {
		return 0, ErrUnverified
	}
	value := r.word()
	if !r.complete() {
		return 0, ErrUnverified
	}
	return value, nil
}
