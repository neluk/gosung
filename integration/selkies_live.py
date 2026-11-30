#!/usr/bin/env python3
"""Run a disposable, local-only Gosung Chrome test. Requires native root."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import grp
import re
import secrets
import shutil
import signal
import socket
import ssl
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
from zoneinfo import ZoneInfo

IMAGE = "lscr.io/linuxserver/chrome:latest"
DOCKER = ["/usr/bin/docker", "--host=unix:///run/docker.sock"]
BINARIES = ("gosung", "gosungctl", "gosung-watchdog", "gosung-chrome", "phase5-controller")
SCENARIOS = ("expiry", "standard", "revoke", "drain", "daemon-kill", "daemon-stop", "daemon-restart",
             "watchdog-kill", "watchdog-stop", "supervisor-kill", "supervisor-stop", "workload-kill")


def run(*args, check=True, timeout=15):
    return subprocess.run(args, check=check, timeout=timeout, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def docker(*args):
    return run(*DOCKER, *args).stdout.strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def report(event, **fields):
    print(json.dumps(dict(event=event, utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                          boot=time.clock_gettime(time.CLOCK_BOOTTIME), **fields)), flush=True)


def wait_for(fn, seconds, description):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = fn()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError("timeout waiting for " + description)


def inspect(container):
    return json.loads(docker("container", "inspect", container))[0]


def controls():
    containers = {}
    for cid in docker("ps", "-aq", "--no-trunc").splitlines():
        info = inspect(cid)
        if "gosung.phase5" not in info["Config"].get("Labels", {}):
            state = info["State"]
            containers[cid] = (info["Name"], state["Status"], state["StartedAt"], state["Pid"])
    host = {}
    for proc in Path("/proc").glob("[0-9]*/stat"):
        try:
            text = proc.read_text()
            fields = text.rsplit(")", 1)[1].split()
            if text.split("(", 1)[1].split(")", 1)[0] in ("chrome", "teleport") and fields[1] == "1":
                host[proc.parent.name] = fields[19]
        except (FileNotFoundError, ProcessLookupError):
            continue
    return containers, host


def test_id(kind):
    lookup = pwd.getpwuid if kind == "uid" else grp.getgrgid
    in_use = set()
    for path in Path("/proc").glob("[0-9]*/status"):
        try:
            fields = [s for s in path.read_text().splitlines() if s.startswith(("Uid:", "Gid:"))]
        except (FileNotFoundError, ProcessLookupError):
            continue
        in_use.update(int(value) for s in fields for value in s.split()[1:])
    while True:
        candidate = 61000 + secrets.randbelow(4000)
        try:
            lookup(candidate)
        except KeyError:
            if candidate not in in_use:
                return candidate


def tcp_closed(port):
    with socket.socket() as client:
        client.settimeout(0.25)
        return client.connect_ex(("127.0.0.1", port)) != 0


def boottime():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class StreamNotReady(Exception):
    pass


class Stream:
    """A TLS-pinned WebSocket observer for the live Selkies data connection."""

    def __init__(self, trial):
        self.closed = None
        self.end_reason = "EOF"
        self.payload = 0
        self.video_payload = 0
        self.ended = threading.Event()
        self.socket = trial.tls.wrap_socket(socket.create_connection(("127.0.0.1", trial.port), timeout=2),
                                            server_hostname="127.0.0.1")
        self.reader = self.socket.makefile("rb")
        try:
            key = base64.b64encode(os.urandom(16)).decode()
            self.socket.sendall((f"GET /api/websockets HTTP/1.1\r\nHost: 127.0.0.1:{trial.port}\r\n"
                                 f"Origin: https://127.0.0.1:{trial.port}\r\nAuthorization: {trial.auth()}\r\n"
                                 f"Connection: Upgrade\r\nUpgrade: websocket\r\n"
                                 f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode())
            status = self.reader.readline(512)
            if status.startswith((b"HTTP/1.1 404 ", b"HTTP/1.1 502 ", b"HTTP/1.1 503 ")):
                raise StreamNotReady()
            require(status.startswith(b"HTTP/1.1 101 "), f"WebSocket upgrade denied ({status!r})")
            accepted = False
            for _ in range(64):
                header = self.reader.readline(4096)
                if header == b"\r\n":
                    break
                if header.lower().startswith(b"sec-websocket-accept:"):
                    challenge = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                    require(header.split(b":", 1)[1].strip() == base64.b64encode(challenge), "WebSocket key mismatch")
                    accepted = True
            require(accepted, "missing WebSocket acceptance")
            self.send("SETTINGS," + json.dumps(dict(initialClientWidth=1024, initialClientHeight=768)))
            self.send("PAGE_SHOWN")
            self.send("START_VIDEO")
            self.send("REQUEST_KEYFRAME")
            self.socket.settimeout(None)
            self.worker = threading.Thread(target=self.read, daemon=True)
            self.worker.start()
            wait_for(lambda: self.payload > 0, 5, "live Selkies binary frames")
        except BaseException:
            self.close()
            raise

    def send(self, message, opcode=1):
        payload = message.encode() if isinstance(message, str) else message
        require(len(payload) < 126, "invalid WebSocket probe message")
        mask = os.urandom(4)
        encoded = bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
        self.socket.sendall(bytes((0x80 | opcode, len(payload) | 0x80)) + mask + encoded)

    def read(self):
        try:
            while header := self.reader.read(2):
                if len(header) != 2:
                    break
                opcode, size = header[0] & 15, header[1] & 127
                require(not header[1] & 128, "unexpected masked server frame")
                if size == 126:
                    size, = struct.unpack("!H", self.reader.read(2))
                if size == 127:
                    size, = struct.unpack("!Q", self.reader.read(8))
                require(size <= 16 << 20, "Selkies frame exceeds probe limit")
                data = self.reader.read(size)
                if len(data) != size:
                    break
                if opcode == 8:
                    self.end_reason = "WebSocket close " + str(int.from_bytes(data[:2]))
                    break
                if opcode == 9:
                    self.send(data, opcode=10)
                if opcode in (0, 2) and data:
                    self.payload += size
                    # The current image produces Annex B AVC or JPEG video.
                    if re.search(rb"\x00\x00(?:\x00)?\x01[\x65\x67\x68]", data) or b"\xff\xd8\xff" in data:
                        self.video_payload += size
                        self.observe_disconnect()
                        break
        except (OSError, ValueError, RuntimeError, struct.error) as error:
            self.end_reason = str(error)
        finally:
            self.closed = boottime()
            self.ended.set()

    def observe_disconnect(self):
        # After identifying video, the same TLS connection is the cutoff
        # probe. Keep reads and writes on one thread to avoid concurrent TLS
        # operations or counting a later media parser error as disconnection.
        self.socket.settimeout(1)
        refresh = boottime() + 1
        while True:
            try:
                if not self.socket.recv(65536):
                    return
            except TimeoutError:
                pass
            if boottime() >= refresh:
                self.send("REQUEST_KEYFRAME")
                refresh = boottime() + 1

    def keep_video_until(self, until):
        if self.ended.wait(max(0, until - boottime())):
            raise RuntimeError("live stream closed before cutoff: " + self.end_reason)

    def close(self):
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        if hasattr(self, "worker"):
            self.worker.join(timeout=2)
        self.reader.close()
        self.socket.close()


class Trial:
    def __init__(self, handles, image, scenario):
        self.handles, self.image, self.scenario = handles, image, scenario
        self.token = secrets.token_hex(16)
        self.root = Path(tempfile.mkdtemp(prefix="gs5-"))
        self.unit = "gosungchrome" + self.token + ".service"
        self.slice = "gosungchrome" + self.token + ".slice"
        self.resource = "chrome-" + self.token
        self.member = "synthetic-" + self.token[:8]
        self.password = secrets.token_hex(32)
        self.cid = None
        self.controller = None
        self.port = None
        self.unit_requested = False
        self.duration = "5s" if scenario == "standard" else "750ms"
        self.renewal = "2s" if scenario == "standard" else "200ms"
        chosen = {test_id("uid") for _ in range(4)}
        while len(chosen) < 5:
            chosen.add(test_id("uid"))
        self.adapter, self.watchdog, self.other_adapter, self.other_watchdog, self.container_uid = sorted(chosen)
        self.other_resource = self.resource + "-other"
        self.gid = test_id("gid")
        self.runtime = self.root / "ipc"
        self.control = self.root / "control"
        self.db = self.root / "db" / "gosung.db"
        self.offset = None
        self.hard_end = None
        self.stop_at = None
        self.before = None

    def setup(self):
        self.before = controls()
        require(tcp_closed(3000) and tcp_closed(3001), "host ports 3000/3001 already in use")
        self.root.chmod(0o711)
        self.runtime.mkdir(mode=0o750)
        os.chown(self.runtime, 0, self.gid)
        self.runtime.chmod(0o750)
        self.db.parent.mkdir(mode=0o700)
        self.control.mkdir(mode=0o700)
        os.mkfifo(self.control / "start", 0o600)
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        (self.private / "credential").write_text(self.password + "\n")
        run("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Gosung Disposable Chrome", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(self.private / "key"), "-out", str(self.private / "cert"))
        self.tls = ssl.create_default_context(cafile=str(self.private / "cert"))
        name = "gosung-phase5-" + self.token
        self.cid = docker("create", "--pull=never", "--name", name,
                          "--label", "gosung.phase5=" + self.token,
                          "--cgroup-parent", self.slice, "--network", "none", "--restart", "no",
                          "--memory", "2g", "--pids-limit", "384", "--cpus", "2",
                          "--shm-size", "512m", "--cap-drop", "NET_RAW",
                          "--security-opt", "no-new-privileges",
                          "--tmpfs", "/config:rw,nosuid,nodev,size=512m,mode=0755",
                          "--mount", f"type=bind,src={self.control},dst=/gosung-control,readonly",
                          "-e", f"PUID={self.container_uid}", "-e", f"PGID={self.gid}", "-e", "TZ=Etc/UTC",
                          "-e", "DISABLE_SUDO=true", "-e", "DISABLE_TERMINALS=true",
                          "-e", "TITLE=Gosung Disposable Chrome",
                          "--entrypoint", "/bin/sh", self.image, "-ec",
                          'read -r action </gosung-control/start; test "$action" = launch; exec /init')
        self.validate_container()
        docker("start", self.cid)
        pid = inspect(self.cid)["State"]["Pid"]
        self.path = Path("/sys/fs/cgroup", self.slice, f"docker-{self.cid}.scope")
        require((self.path / "cgroup.kill").is_file(), "dedicated cgroup.kill unavailable")
        require(Path(f"/proc/{pid}/cgroup").read_text() == f"0::/{self.slice}/docker-{self.cid}.scope\n",
                "container is outside its dedicated cgroup")
        loopback = run("/usr/bin/nsenter", "-t", str(pid), "-n", "/usr/sbin/ip", "-br", "link").stdout
        require(len(loopback.splitlines()) == 1 and loopback.startswith("lo"), "container has an external interface")
        if self.scenario in ("expiry", "standard"):
            now = dt.datetime.now(dt.timezone.utc)
            cutoff = now.replace(hour=19, minute=0, second=0, microsecond=0)
            if (cutoff - now).total_seconds() < 60:
                cutoff += dt.timedelta(days=1)
            self.offset = int(cutoff.timestamp()) * 10**9 - time.time_ns() - 30 * 10**9
            self.day = cutoff.date().isoformat()
            self.hard_end = int(cutoff.timestamp()) * 10**9 - self.offset
        else:
            for zone in ("UTC", "America/Los_Angeles", "Pacific/Honolulu", "Asia/Tokyo"):
                now = dt.datetime.now(ZoneInfo(zone))
                if now.hour < 18:
                    break
            self.day = now.date().isoformat()
            (self.private / "policy").write_text(f"timezone: {zone}\nreward_minutes: 30\ndaily_cutoff: \"19:00\"\n")
        self.start_controller(provision=True)
        self.ctl("initialize")
        self.ctl("enroll", self.resource, str(self.adapter), str(self.watchdog))
        self.ctl("enroll", self.other_resource, str(self.other_adapter), str(self.other_watchdog))
        self.unit_requested = True
        app = self.handles / "gosung-chrome"
        cleanup = f"{app} kill -run-id {self.token} -container-id {self.cid}"
        run("/usr/bin/systemd-run", "--quiet", "--collect", "--unit", self.unit,
            "--service-type=notify", "-p", "NotifyAccess=main", "-p", "WatchdogSec=1s",
            "-p", "WatchdogSignal=SIGKILL", "-p", "Restart=no", "-p", "KillMode=control-group",
            "-p", "RuntimeMaxSec=100s", "-p", "TimeoutStartSec=5s", "-p", "TimeoutStopSec=5s",
            "-p", "ExecStopPost=" + cleanup, str(app), "serve", "-run-id", self.token, "-container-id", self.cid,
            "-container-pid", str(pid), "-watchdog", str(self.handles / "gosung-watchdog"),
            "-socket-dir", str(self.runtime), "-adapter-uid", str(self.adapter), "-watchdog-uid", str(self.watchdog),
            "-access-gid", str(self.gid), "-member", self.member, "-resource", self.resource,
            "-day", self.day, "-launch-fifo", str(self.control / "start"),
            "-cert", str(self.private / "cert"), "-key", str(self.private / "key"),
            "-credential", str(self.private / "credential"))
        self.port = wait_for(lambda: self.journal_match(r"chrome_listening=https://127\.0\.0\.1:(\d+)"), 5, "HTTPS startup")
        self.port = int(self.port)
        report("configured", scenario=self.scenario, duration=self.duration, renewal=self.renewal,
               shifted_wall=self.offset is not None, test_elapsed_cutoff_unix_ns=self.hard_end, port=self.port,
               owner=self.token, container_id=self.cid)

    def validate_container(self):
        info = inspect(self.cid)
        config, host, network = info["Config"], info["HostConfig"], info["NetworkSettings"]
        require(info["Id"] == self.cid and config["Labels"].get("gosung.phase5") == self.token,
                "unexpected Docker container ownership")
        require(info["Image"] == self.image and host["NetworkMode"] == "none"
                and list(network["Networks"]) == ["none"] and not host["PortBindings"]
                and not host["PublishAllPorts"] and host["RestartPolicy"]["Name"] == "no"
                and not host["Privileged"] and not host["PidMode"] and not host.get("Devices")
                and not host.get("Binds") and not host.get("VolumesFrom"),
                "unsafe disposable Docker configuration")
        require(host["CgroupParent"] == self.slice and set(host["Tmpfs"]) == {"/config"}
                and len(host["Mounts"]) == 1 and host["Mounts"][0]["Source"] == str(self.control)
                and host["Mounts"][0]["Target"] == "/gosung-control" and host["Mounts"][0]["ReadOnly"],
                "unexpected Docker storage scope")

    def start_controller(self, provision=False):
        env = {"PATH": "/usr/bin:/bin"}
        if self.offset is None:
            args = [str(self.handles / "gosung"), "-db", str(self.db), "-policy", str(self.private / "policy"),
                    "-socket-dir", str(self.runtime), "-access-gid", str(self.gid),
                    "-lease-duration", self.duration, "-lease-renewal", self.renewal]
            if provision:
                args += ["-provision"]
        else:
            args = [str(self.handles / "phase5-controller"), "-test.run=^TestLiveController$", "-test.v"]
            env.update(GOSUNG_PHASE5_TEST_CONTROLLER="1", GOSUNG_WALL_OFFSET_NS=str(self.offset),
                       GOSUNG_DB=str(self.db), GOSUNG_ACCESS_GID=str(self.gid),
                       GOSUNG_LEASE_DURATION=self.duration, GOSUNG_LEASE_RENEWAL=self.renewal,
                       GOSUNG_SOCKET_DIR=str(self.runtime), GOSUNG_PROVISION=str(int(provision)))
        with (self.private / "controller.log").open("ab") as log:
            self.controller = subprocess.Popen(args, env=env, stdout=log, stderr=log)
        wait_for(lambda: self.ctl("status", check=False).returncode == 0, 6, "authorization daemon startup")

    def ctl(self, *args, check=True):
        return run(str(self.handles / "gosungctl"), "-socket-dir", str(self.runtime), *args, check=check)

    def access(self, operation, uid=None, resource=None, check=True):
        return run("/usr/bin/setpriv", "--reuid", str(uid or self.adapter), "--regid", str(self.gid),
                   "--clear-groups", str(self.handles / "gosung-chrome"), "adapter",
                   "-op", operation, "-socket-dir", str(self.runtime), "-member", self.member,
                   "-resource", resource or self.resource, "-day", self.day, check=check)

    def auth(self, password=None):
        clear = f"{self.member}:{password or self.password}".encode()
        return "Basic " + base64.b64encode(clear).decode()

    def request(self, path="/", method="GET", password=None, authenticated=True):
        headers = {"Content-Length": "0"}
        if authenticated:
            headers["Authorization"] = self.auth(password)
        if method == "POST":
            headers["X-Gosung-Redeem"] = "1"
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=1.5)
        try:
            conn.request(method, path, headers=headers)
            reply = conn.getresponse()
            return reply.status, reply.read(1 << 20)
        except (OSError, http.client.HTTPException):
            return None, b""
        finally:
            conn.close()

    def journal(self, raw=False):
        args = ["--output=json"] if raw else ["-o", "cat"]
        return run("/usr/bin/journalctl", "-u", self.unit, "--no-pager", *args).stdout

    def journal_match(self, pattern):
        match = re.search(pattern, self.journal())
        return match.group(1) if match else None

    def expect_ready(self):
        require(self.request(authenticated=False)[0] == 401, "unauthenticated route did not deny")
        require(self.request(password="invalid")[0] == 401, "incorrect member credential did not deny")
        require(self.request()[0] == 403, "pre-eligibility access did not deny")
        require(self.request("/_gosung/redeem", "POST")[0] == 403, "redeem without eligibility did not deny")
        require(self.access("redeem", uid=self.watchdog, check=False).returncode != 0, "watchdog used adapter API")
        require(self.access("redeem", uid=self.other_adapter, check=False).returncode != 0,
                "foreign adapter used this resource")
        require("browser_launch=true" not in self.journal(), "browser activated before eligibility")
        self.ctl("issue-simulated", self.member, self.resource)
        require(self.request("/_gosung/redeem", "POST")[0] == 204, "eligible redemption failed")
        self.initial_session = json.loads(self.access("redeem").stdout)["session"]
        with ThreadPoolExecutor(max_workers=4) as executor:
            replies = list(executor.map(lambda _: self.request("/_gosung/redeem", "POST")[0], range(4)))
        require(replies == [204] * 4, "concurrent duplicate redemption failed")
        duplicate = json.loads(self.access("redeem").stdout)["session"]
        require(all(self.initial_session[k] == duplicate[k] for k in ("deadline", "redeemed_at")),
                "duplicate redemption extended the session")
        def chrome_page():
            status, content = self.request()
            return content if status == 200 else None
        html = wait_for(chrome_page, 18, "Selkies HTTP")
        def workload():
            table = docker("top", self.cid, "-eo", "pid,comm,args")
            chrome = [line for line in table.splitlines()
                      if re.search(r"\b(?:chrome|chromium)(?:-browser)?\s", line, re.I)]
            return chrome if chrome and re.search(r"selkies|gst", table, re.I) else None
        chrome = wait_for(workload, 14, "Chrome and Selkies processes")
        require(tcp_closed(3000) and tcp_closed(3001), "direct host connection unexpectedly worked")
        report("live_http", scenario=self.scenario, html_bytes=len(html), direct_3000_3001="denied",
               chrome_processes=len(chrome),
               workload_memory_bytes=int((self.path / "memory.current").read_text()),
               workload_pids=int((self.path / "pids.current").read_text()))

    def exercise(self):
        def connect():
            try:
                return Stream(self)
            except StreamNotReady:
                return None
        stream = wait_for(connect, 8, "ready Selkies WebSocket")
        try:
            wait_for(lambda: stream.video_payload > 0, 3, "encoded live video")
            report("live_stream", scenario=self.scenario, binary_bytes=stream.payload,
                   identified_video_bytes=stream.video_payload)
            if self.scenario == "smoke":
                return
            self.cutover(stream)
        finally:
            stream.close()

    def cutover(self, stream):
        scenario = self.scenario
        if scenario == "standard":
            stream.keep_video_until(boottime() + 6)
            require(self.request()[0] == 200, "authorized refresh failed on renewed lease")
            retry = json.loads(self.access("redeem").stdout)["session"]
            require(retry["deadline"] == self.initial_session["deadline"], "renewal extended session deadline")
        elif scenario not in ("expiry",):
            require(not stream.ended.wait(0.8), "stream failed to renew a short lease")
        wall_sample = time.time_ns()
        elapsed_sample = boottime()
        self.stop_at = (elapsed_sample + (self.hard_end - wall_sample) / 10**9
                        if self.hard_end is not None else elapsed_sample)
        if scenario == "revoke":
            result = self.ctl("revoke", self.member, self.resource, self.day)
            require(json.loads(result.stdout)["session"]["state"] == "forfeited", "revocation was not durable")
        elif scenario == "drain":
            self.controller.terminate()
        elif scenario.startswith("daemon-"):
            how = signal.SIGSTOP if scenario.endswith("stop") else signal.SIGKILL
            self.controller.send_signal(how)
            if scenario == "daemon-restart":
                self.controller.wait(timeout=5)
                self.start_controller()
                state = json.loads(self.ctl("status").stdout)["service"]
                require(state["state"] == "LOCKED" and state["marker"] == "FAULTED",
                        "replacement daemon served before trusted recovery")
        elif scenario.startswith("watchdog-"):
            how = signal.SIGKILL if scenario.endswith("kill") else signal.SIGSTOP
            pid = int(self.journal_match(r"watchdog_pid=(\d+)"))
            require(os.path.samefile(f"/proc/{pid}/exe", self.handles / "gosung-watchdog"),
                    "unexpected process at watchdog PID")
            self.stop_at = boottime()
            os.kill(pid, how)
        elif scenario.startswith("supervisor-"):
            how = "SIGKILL" if scenario.endswith("kill") else "SIGSTOP"
            self.stop_at = boottime()
            run("/usr/bin/systemctl", "kill", "--kill-whom=main", "--signal=" + how, self.unit)
        elif scenario == "workload-kill":
            self.stop_at = boottime()
            (self.path / "cgroup.kill").write_text("1")
        else:
            require(self.hard_end is not None, "missing expiry deadline")
            stream.keep_video_until(self.stop_at - 0.25)

        before = max(0, self.stop_at - boottime())
        require(stream.ended.wait(before + 7), "existing Selkies stream did not disconnect")
        require(stream.closed >= self.stop_at - 0.050,
                f"stream stopped early by {self.stop_at - stream.closed:.3f}s ({stream.end_reason})")
        reconnect_status, _ = self.request()
        require(reconnect_status in (None, 403, 503), "post-cutoff reconnection succeeded")
        reconnect = boottime()
        state = wait_for(self.workload_exited, 5, "Docker exit and empty cgroup")
        finished = boottime()
        require(tcp_closed(self.port), "frontend listener remains after workload exit")
        require(tcp_closed(3000) and tcp_closed(3001), "direct ports reachable after cutoff")
        gate = empty = None
        for line in self.journal(raw=True).splitlines():
            row = json.loads(line)
            note = row.get("MESSAGE", "")
            if gate is None and "gate_denied=true" in note:
                gate = int(row["__REALTIME_TIMESTAMP"]) / 10**6
            if empty is None and "workload_empty=true" in note:
                empty = int(row["__REALTIME_TIMESTAMP"]) / 10**6
        anchor_wall = wall_sample / 10**9 + (self.stop_at - elapsed_sample)
        report("contained", scenario=scenario, initiator_boot=self.stop_at,
               gate_denial_ms=None if gate is None else round((gate - anchor_wall) * 1000, 3),
               stream_disconnect_ms=round((stream.closed - self.stop_at) * 1000, 3),
               cgroup_empty_ms=None if empty is None else round((empty - anchor_wall) * 1000, 3),
               workload_exit_observed_ms=round((finished - self.stop_at) * 1000, 3),
               reconnect_checked_ms=round((reconnect - self.stop_at) * 1000, 3),
               exit_code=state["ExitCode"], oom_killed=state["OOMKilled"], reconnect_denied=True)
        require(not state["OOMKilled"], "workload exited due to OOM")

        if scenario in ("expiry", "standard", "workload-kill"):
            # The launch FIFO is already unlinked. Replaying a Docker start
            # cannot start /init or re-expose Chrome.
            docker("start", self.cid)
            restart = wait_for(self.workload_exited, 4, "one-shot startup refusal after restart")
            require(restart["ExitCode"] != 0 and tcp_closed(self.port), "restart restored browser access")
            report("workload_restart_denied", scenario=scenario)
        if scenario in ("expiry", "standard"):
            # Reconcile expiry through the service while its clock is still
            # available, before testing the separate shutdown interlock.
            require(self.access("admit", check=False).returncode != 0, "expired reward admitted")
        self.verify_durable_state()

    def workload_exited(self):
        state = inspect(self.cid)["State"]
        events = self.path / "cgroup.events"
        try:
            empty = events.read_text().startswith("populated 0\n")
        except FileNotFoundError:
            empty = True
        return state if empty and state["Status"] == "exited" and state["Pid"] == 0 else None

    def verify_durable_state(self):
        if self.controller.poll() is None:
            self.controller.send_signal(signal.SIGCONT)
            self.controller.terminate()
        self.controller.wait(timeout=12)
        self.start_controller()
        status = json.loads(self.ctl("status").stdout)["service"]
        require(status["state"] == "LOCKED" and status["marker"] == "FAULTED",
                "controller restart incorrectly certified CLEAN")
        require(self.access("redeem", check=False).returncode != 0, "unsafe restart allowed redemption")
        self.ctl("recover")
        require(self.access("redeem", check=False).returncode != 0, "trusted recovery restored spent time")
        self.ctl("issue-simulated", self.member, self.resource)
        require(self.access("redeem", check=False).returncode != 0, "reissue restored spent time")
        self.controller.terminate()
        self.controller.wait(timeout=12)
        with sqlite3.connect(f"file:{self.db}?mode=ro", uri=True) as database:
            rows = database.execute(
                "SELECT grant_state, session_state, boot_deadline FROM grants WHERE member=? AND reward_day=?",
                (self.member, self.day)).fetchall()
            require(len(rows) == 1 and rows[0][0] == "redeemed" and rows[0][1] in ("expired", "forfeited"),
                    "durable daily consumption not preserved")
            expected = "expired" if self.scenario in ("expiry", "standard") else "forfeited"
            require(rows[0][1] == expected, f"unexpected terminal state ({rows[0][1]})")
            kinds = database.execute("SELECT kind FROM lifecycle_events WHERE member=? AND reward_day=?",
                                     (self.member, self.day)).fetchall()
            require(("redeemed",) in kinds and any(k[0] in ("session_expired", "forfeited") for k in kinds),
                    "durable audit evidence missing")
        report("durable_state", scenario=self.scenario, daily_consumption=True,
               terminal_state=rows[0][1], original_wall_deadline=self.initial_session["deadline"],
               original_elapsed_deadline=rows[0][2] / 10**9, restored_time=False)

    def cleanup(self):
        errors = []
        if self.unit_requested:
            result = run("/usr/bin/systemctl", "stop", self.unit, check=False)
            if result.returncode and "not loaded" not in result.stderr:
                errors.append("systemd stop: " + result.stderr.strip())
        if self.controller is not None:
            if self.controller.poll() is None:
                self.controller.send_signal(signal.SIGCONT)
                self.controller.terminate()
            try:
                self.controller.wait(timeout=12)
            except subprocess.TimeoutExpired:
                self.controller.kill()
                self.controller.wait(timeout=5)
        if self.cid is not None:
            try:
                require(inspect(self.cid)["Config"]["Labels"]["gosung.phase5"] == self.token,
                        "refusing to clean up foreign container")
                docker("rm", "-f", self.cid)
                require(self.cid not in docker("ps", "-aq", "--no-trunc").splitlines(),
                        "container remains after cleanup")
            except (RuntimeError, subprocess.SubprocessError) as problem:
                errors.append(str(problem))
        group = Path("/sys/fs/cgroup", self.slice)
        if group.exists():
            try:
                require((group / "cgroup.events").read_text().startswith("populated 0\n"),
                        "refusing to remove a nonempty disposable slice")
                run("/usr/bin/systemctl", "stop", self.slice)
                require(not group.exists(), "disposable slice cgroup remains")
            except (RuntimeError, OSError, subprocess.SubprocessError) as problem:
                errors.append(str(problem))
        if self.unit_requested and run("/usr/bin/systemctl", "is-active", self.unit, check=False).stdout.strip() == "active":
            errors.append("transient supervisor still active")
        if self.port is not None and not tcp_closed(self.port):
            errors.append("HTTPS listener remains")
        if hasattr(self, "path") and self.path.exists():
            errors.append("workload cgroup remains after cleanup")
        if self.before is not None:
            try:
                require(controls() == self.before, "unrelated control baseline changed")
            except (RuntimeError, subprocess.SubprocessError) as problem:
                errors.append(str(problem))
        if errors:
            raise RuntimeError("; ".join(errors) + f"; private run retained at {self.root}")
        shutil.rmtree(self.root)
        report("cleaned", scenario=self.scenario, controls_unchanged=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary-dir", required=True, type=Path)
    parser.add_argument("scenarios", nargs="*", metavar="SCENARIO",
                        help="expiry, standard, revoke, drain, daemon-kill, daemon-stop, daemon-restart, watchdog-kill, "
                             "watchdog-stop, supervisor-kill, supervisor-stop, workload-kill or smoke "
                             "(default: all except smoke)")
    args = parser.parse_args()
    if any(s not in (*SCENARIOS, "smoke") for s in args.scenarios):
        parser.error("unknown scenario")
    require(os.geteuid() == 0, "run with native sudo -n")
    def terminate(_sig, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, terminate)
    os.umask(0o077)
    info = docker("info", "--format", "{{.CgroupDriver}} {{.CgroupVersion}}")
    require(info == "systemd 2", "Docker systemd cgroup v2 required")
    image = docker("image", "inspect", IMAGE, "--format", "{{.Id}}")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "cached Chrome image required")
    with tempfile.TemporaryDirectory(prefix="gs5-bin-") as path:
        handles = Path(path)
        handles.chmod(0o755)
        for name in BINARIES:
            target = handles / name
            shutil.copyfile(args.binary_dir / name, target)
            target.chmod(0o755)
        failures = []
        for scenario in args.scenarios or SCENARIOS:
            trial = Trial(handles, image, scenario)
            try:
                trial.setup()
                trial.expect_ready()
                trial.exercise()
            except Exception as error:
                failures.append(scenario)
                report("failed", scenario=scenario, reason=str(error))
                print(trial.journal(), flush=True)
                if hasattr(trial, "private") and (trial.private / "controller.log").exists():
                    print((trial.private / "controller.log").read_text()[-2000:], flush=True)
            finally:
                trial.cleanup()
        require(not failures, "failed scenarios: " + ", ".join(failures))


if __name__ == "__main__":
    main()
