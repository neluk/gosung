//go:build linux && amd64 && cgo

package inert

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"gosung/internal/lease"
)

func storeBody(entries ...storeEntry) busBytes {
	var b busBytes
	b.word(0)
	b.align(8)
	for _, e := range entries {
		b.align(8)
		b.str(e.name)
		b.word(e.mode)
		b.word(e.major)
		b.word(e.minor)
		b.align(8)
		b = binary.LittleEndian.AppendUint64(b, e.inode)
		b.word(e.rmajor)
		b.word(e.rminor)
		b.str(e.path)
		b.word(e.flags)
	}
	binary.LittleEndian.PutUint32(b, uint32(len(b)-8))
	return b
}

func TestProfileStoreParsing(t *testing.T) {
	entry := storeEntry{"profile", syscall.S_IFDIR | 0700, 123, 456, 1 << 40, 0, 0, "/tmp-fixture", syscall.O_DIRECTORY}
	body := storeBody(entry)
	got, err := parseProfileStore(&busReader{data: body})
	if err != nil || got != entry {
		t.Fatalf("valid response: %+v %v", got, err)
	}
	other := entry
	other.name = "unrelated"
	cases := map[string][]byte{"empty": storeBody(), "duplicate": storeBody(entry, entry), "extra": storeBody(entry, other), "missing": storeBody(other), "oversized": make([]byte, 16384+9)}
	binary.LittleEndian.PutUint32(cases["oversized"], 16385)
	for name, index := range map[string]int{"array-length": 0, "array-padding": 4, "name-length": 8, "name-terminator": 19, "path-utf8": 52} {
		b := append(busBytes(nil), body...)
		b[index] = 0xff
		cases[name] = b
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := parseProfileStore(&busReader{data: data}); e == nil {
				t.Fatal("accepted malformed store")
			}
		})
	}
	for i := 0; i < len(body); i++ {
		if _, e := parseProfileStore(&busReader{data: body[:i]}); e == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
}

func lockedTestProfile(t *testing.T, path string) (*os.File, ExpectedTransfer) {
	t.Helper()
	f, err := os.OpenFile(path, syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	fixtureOK(t, err)
	t.Cleanup(func() { f.Close() })
	fixtureOK(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)) // create the fixture's original lock
	return f, ExpectedTransfer{Message: Transfer{Kind: ProfileHandle}, Object: pin(t, f), ProfileUID: uint32(os.Getuid()), ProfileGID: uint32(os.Getgid())}
}

func TestProfileStoreLocalEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker")
	fixtureOK(t, os.Mkdir(path, 0700))
	f, e := lockedTestProfile(t, path)
	for _, change := range []func(*ExpectedTransfer){
		func(e *ExpectedTransfer) { e.ProfileUID++ }, func(e *ExpectedTransfer) { e.ProfileGID++ }, func(e *ExpectedTransfer) { e.Object.Inode++ },
	} {
		bad := e
		change(&bad)
		if _, err := localProfileEntry(f, bad, path); err == nil {
			t.Fatal("accepted wrong pin or owner")
		}
	}
	if _, err := localProfileEntry(f, e, path+"-replaced"); err == nil {
		t.Fatal("accepted wrong path")
	}
	other, err := os.Open(path)
	fixtureOK(t, err)
	defer other.Close()
	if _, err := localProfileEntry(other, e, path); err == nil {
		t.Fatal("same inode reopened without original OFD lock")
	}
	fixtureOK(t, VerifyProfileLock(f))
}

// Script replies on a real Unix stream using the production request/reply
// codec. The caller can change the authenticated sender or any individual
// field at either sample without mutating a manager or a live store.
type storeReply struct {
	sig, sender         string
	body                busBytes
	failure, disconnect bool
}

func serveStoreReplies(conn *net.UnixConn, replies []storeReply) error {
	defer conn.Close()
	for i, reply := range replies {
		var header [16]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return err
		}
		fields := binary.LittleEndian.Uint32(header[12:])
		bodyLen := binary.LittleEndian.Uint32(header[4:])
		if _, err := io.CopyN(io.Discard, conn, int64((fields+7)&^7+bodyLen)); err != nil {
			return err
		}
		if reply.disconnect {
			return nil
		}
		var h busBytes
		h = append(h, 5)
		h.sig("u")
		h.word(uint32(i + 1))
		for _, field := range []struct {
			tag         byte
			kind, value string
		}{{6, "s", ":1.20"}, {7, "s", reply.sender}, {8, "g", reply.sig}} {
			h.align(8)
			h = append(h, field.tag)
			h.sig(field.kind)
			if field.kind == "g" {
				h.sig(field.value)
			} else {
				h.str(field.value)
			}
		}
		p := busBytes{'l', 2, 0, 1}
		if reply.failure {
			p[1] = 3
			h.align(8)
			h = append(h, 4)
			h.sig("s")
			h.str("org.freedesktop.DBus.Error.AccessDenied")
		}
		p.word(uint32(len(reply.body)))
		p.word(uint32(i + 20))
		p.word(uint32(len(h)))
		p = append(p, h...)
		p.align(8)
		p = append(p, reply.body...)
		if _, err := conn.Write(p); err != nil {
			return err
		}
	}
	return nil
}

func TestProfileStoreInspection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker")
	fixtureOK(t, os.Mkdir(path, 0700))
	f, e := lockedTestProfile(t, path)
	local, err := localProfileEntry(f, e, path)
	fixtureOK(t, err)
	handle, err := fixturePIDFD(os.Getpid())
	fixtureOK(t, err)
	defer handle.Close()
	var unit, pid busBytes
	unit.str(supervisorStorePath)
	unit.str(supervisorRole.unit())
	unit.word(16)
	unit = append(unit, make([]byte, 15)...)
	unit = append(unit, 1)
	pid.sig("u")
	pid.word(uint32(os.Getpid()))
	want := managerIdentity{supervisorRole.unit(), "00000000000000000000000000000001", uint32(os.Getpid())}
	var single busBytes
	single.sig("u")
	single.word(1)
	cases := map[string]func([]storeReply){"matching": nil,
		"unreported-extra-entry": func(r []storeReply) { var v busBytes; v.sig("u"); v.word(2); r[4].body = v },
		"wrong-unit": func(r []storeReply) {
			var u busBytes
			u.str(supervisorStorePath)
			u.str(gateRoles[0].unit())
			u.word(16)
			u = append(u, unit[len(unit)-16:]...)
			r[0].body = u
		},
		"new-manager-owner":        func(r []storeReply) { r[5].sender = ":1.70" },
		"wrong-signature":          func(r []storeReply) { r[3].sig = "a(s)" },
		"denied":                   func(r []storeReply) { r[3].failure = true },
		"disconnect":               func(r []storeReply) { r[3].disconnect = true },
		"new-invocation":           func(r []storeReply) { u := append(busBytes(nil), unit...); u[len(u)-1] = 2; r[6].body = u },
		"new-main":                 func(r []storeReply) { var p busBytes; p.sig("u"); p.word(want.MainPID + 1); r[7].body = p },
		"wrong-object-path":        func(r []storeReply) { u := append(busBytes(nil), unit...); u[4] = 'x'; r[0].body = u },
		"removed-after-first-dump": func(r []storeReply) { r[5].body = storeBody() },
	}
	for name, change := range map[string]func(*storeEntry){
		"inode": func(e *storeEntry) { e.inode++ }, "major": func(e *storeEntry) { e.major++ }, "minor": func(e *storeEntry) { e.minor++ },
		"type": func(e *storeEntry) { e.mode = syscall.S_IFREG | 0700 }, "permissions": func(e *storeEntry) { e.mode = syscall.S_IFDIR | 0755 },
		"flags": func(e *storeEntry) { e.flags |= syscall.O_RDWR }, "rmajor": func(e *storeEntry) { e.rmajor++ },
		"rminor": func(e *storeEntry) { e.rminor++ }, "path": func(e *storeEntry) { e.path += " (deleted)" },
	} {
		entry := local
		change(&entry)
		cases[name] = func(r []storeReply) { r[5].body = storeBody(entry) }
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
			fixtureOK(t, err)
			toConn := func(n int) *net.UnixConn {
				file := os.NewFile(uintptr(n), "fixture")
				defer file.Close()
				conn, err := net.FileConn(file)
				fixtureOK(t, err)
				fixtureOK(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
				return conn.(*net.UnixConn)
			}
			client, server := toConn(fds[0]), toConn(fds[1])
			b := queryBus{conn: client, reader: bufio.NewReader(client), unique: ":1.20", manager: ":1.21"}
			replies := []storeReply{
				{sig: "osay", body: unit}, {sig: "v", body: pid}, // opening identity
				{sig: "v", body: single}, {sig: storeSignature, body: storeBody(local)},
				{sig: "v", body: single}, {sig: storeSignature, body: storeBody(local)},
				{sig: "osay", body: unit}, {sig: "v", body: pid}, // closing identity
			}
			for i := range replies {
				replies[i].sender = b.manager
			}
			if edit != nil {
				edit(replies)
			}
			done := make(chan error, 1)
			go func() { done <- serveStoreReplies(server, replies) }()
			err = b.inspectProfile(handle, f, want, supervisorStorePath, e, path)
			client.Close()
			serverErr := <-done
			if edit == nil {
				fixtureOK(t, err)
				fixtureOK(t, serverErr)
			} else if err == nil {
				t.Fatal("accepted inconsistent inspection")
			}
		})
	}
}

func TestNativeProfileFDStore(t *testing.T) {
	if os.Getenv("GOSUNG_TEST_USER_FDSTORE") != "1" {
		t.Skip("explicit disposable user service only")
	}
	if os.Getuid() == 0 {
		t.Fatal("expected ordinary user")
	}
	token := lease.NewToken()
	unit := "gosungfdstore" + token + ".service"
	exe, err := os.Executable()
	fixtureOK(t, err)
	path := filepath.Join(t.TempDir(), "worker")
	fixtureOK(t, os.Mkdir(path, 0700))
	cmd := exec.Command("/usr/bin/systemd-run", "--user", "--quiet", "--pipe", "--wait", "--collect", "--unit="+unit,
		"--property=RuntimeMaxSec=15s", "--property=Type=exec", "--property=NotifyAccess=main", "--property=NoNewPrivileges=yes",
		"--property=FileDescriptorStoreMax=1", "--property=FileDescriptorStorePreserve=no",
		"--setenv=GOSUNG_TEST_FDSTORE_TOKEN="+token, "--setenv=GOSUNG_TEST_FDSTORE_PATH="+path,
		"--", exe, "-test.run=^TestProfileStoreService$", "-test.v", "-test.timeout=12s")
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	fixtureOK(t, err)
}

func TestProfileStoreService(t *testing.T) {
	token := os.Getenv("GOSUNG_TEST_FDSTORE_TOKEN")
	if !lease.ValidToken(token) {
		t.Skip("disposable service main only")
	}
	unit := "gosungfdstore" + token + ".service"
	object := "/org/freedesktop/systemd1/unit/gosungfdstore" + token + "_2eservice"
	self, err := fixturePIDFD(os.Getpid())
	fixtureOK(t, err)
	defer self.Close()
	b, err := openManager(fmt.Sprintf("/run/user/%d/bus", os.Getuid()))
	fixtureOK(t, err)
	defer b.conn.Close()
	want := managerIdentity{unit, os.Getenv("INVOCATION_ID"), uint32(os.Getpid())}
	id, err := b.identity(self, true, object)
	fixtureOK(t, err)
	if id != want {
		t.Fatal("not the disposable service main", id)
	}
	path := os.Getenv("GOSUNG_TEST_FDSTORE_PATH")
	f, e := lockedTestProfile(t, path)
	if err := b.inspectProfile(self, f, want, object, e, path); !errors.Is(err, ErrUnverified) {
		t.Fatal("expected empty store rejection", err)
	}
	notify, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: os.Getenv("NOTIFY_SOCKET"), Net: "unixgram"})
	fixtureOK(t, err)
	defer notify.Close()
	fixtureOK(t, queueProfileAndBarrier(notify, f))
	entry, err := b.dumpProfile(object)
	fixtureOK(t, err)
	local, err := localProfileEntry(f, e, path)
	fixtureOK(t, err)
	t.Logf("user manager %s service %+v; reported %+v; local %+v", b.manager, id, entry, local)
	fixtureOK(t, b.inspectProfile(self, f, want, object, e, path))
}

func TestProfileStorePolicy(t *testing.T) {
	for _, role := range []string{"supervisor", "chrome", "watchdog", "actuator"} {
		for _, kind := range []string{"dbus", "apparmor"} {
			cmd := exec.Command("sh", filepath.Join("..", "..", "integration", "inert", "render-policy.sh"), role, kind)
			out, err := cmd.Output()
			fixtureOK(t, err)
			n := strings.Count(string(out), "DumpFileDescriptorStore")
			if role == "supervisor" {
				if n != 1 || !strings.Contains(string(out), supervisorStorePath) {
					t.Fatalf("%s %s missing exact method", role, kind)
				}
			} else if n != 0 {
				t.Fatalf("%s %s acquired store read authority", role, kind)
			}
		}
	}
}
