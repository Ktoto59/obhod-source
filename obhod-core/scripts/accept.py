#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Local-only acceptance oracle. Every HTTP request uses a fresh TCP connection."""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
import pathlib
import platform
import select
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import uuid

LO = "127.0.0.1"
DATA = bytes(range(256)) * 8192


def exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError
        buf.extend(chunk)
    return bytes(buf)


def endpoint(address):
    return b"\x01" + socket.inet_aton(address[0]) + struct.pack("!H", address[1])


def decode(data):
    assert len(data) == 7 and data[0] == 1
    return socket.inet_ntoa(data[1:5]), struct.unpack("!H", data[5:])[0]


def port():
    # The DNS and proxy listeners may require both protocols. Even a freshly
    # allocated TCP port can be excluded or already bound for UDP on Windows.
    for n in range(256):
        with socket.socket() as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            first, second = (tcp,udp) if n%2==0 else (udp,tcp)
            first.bind((LO,0))
            addr = first.getsockname()
            try:
                second.bind(addr)
            except OSError:
                continue
            return addr[1]
    raise OSError("could not reserve a loopback TCP and UDP pair")


class Exit(socketserver.BaseRequestHandler):
    """A local SOCKS5 exit with a separate, observed downloader and UDP sink."""
    def handle(self):
        s = self.request
        s.settimeout(20)
        auth = exact(s, 2)
        assert auth[0] == 5 and 0 in exact(s, auth[1])
        s.sendall(b"\5\0")
        command = exact(s, 3)[1]
        kind = exact(s, 1)
        if kind == b"\x04":
            raw = exact(s, 18)
            address = (socket.inet_ntop(socket.AF_INET6, raw[:16]), int.from_bytes(raw[16:], "big"))
        else:
            address = decode(kind + exact(s, 6))
        if command == 3:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((LO, 0))
                s.sendall(b"\5\0\0" + endpoint(udp.getsockname()))
                while True:
                    ready = select.select([s, udp], [], [], 25)[0]
                    if not ready or s in ready:
                        return
                    frame, peer = udp.recvfrom(65535)
                    self.server.events.append((self.server.name, "UDP", decode(frame[3:10])))
                    udp.sendto(frame[:10] + self.server.name.encode() + frame[10:], peer)
        else:
            assert command == 1
            self.server.events.append((self.server.name, "TCP", address))
            s.sendall(b"\5\0\0" + endpoint(self.server.server_address))
            if self.server.gate is None:
                while data := s.recv(1):
                    s.sendall(self.server.name.encode() + data)
                return
            send_http(s, self.server.name, self.server.gate)


def send_http(sock, name, gate, hold_timeout=90):
    request = b""
    while b"\r\n\r\n" not in request:
        part = sock.recv(2048)
        if not part:
            return
        request += part
    slow = b" /slow " in request
    body = DATA if slow else name.encode()
    sock.sendall(f"HTTP/1.1 200 OK\r\nX-Exit: {name}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
    sock.sendall(body[:65536])
    if slow:
        if not gate.wait(hold_timeout):
            raise TimeoutError(f"fixture did not release held download in {hold_timeout}s")
        sock.sendall(body[65536:])


class Direct(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.events.append(("direct", "TCP", self.server.server_address))
        send_http(self.request, "direct", self.server.gate)


class UDPDirect(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.events.append(("direct", "UDP", self.server.server_address))
        sock.sendto(b"direct" + data, self.client_address)


def serve(stack, handler, name, events, gate, bind=LO):
    cls = socketserver.ThreadingUDPServer if handler is UDPDirect else socketserver.ThreadingTCPServer
    server = stack.enter_context(cls((bind, 0), handler))
    server.daemon_threads = True
    server.events, server.name, server.gate = events, name, gate
    threading.Thread(target=server.serve_forever, args=(0.03,), daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_address


def socks(addr, dest, command=1, deny=False):
    s = socket.create_connection(addr, 8)
    s.sendall(b"\5\1\0")
    assert exact(s, 2) == b"\5\0"
    s.sendall(bytes([5, command, 0]) + endpoint(dest))
    response = exact(s, 10)
    if deny:
        assert response[1] != 0
        s.close()
        return
    assert response[1] == 0, response
    return s, decode(response[3:])


def download(proxy, target, expected, slow=False):
    s, _ = socks(proxy, target)
    s.sendall(b"GET " + (b"/slow" if slow else b"/") + b" HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")
    response = http.client.HTTPResponse(s)
    response.begin()
    assert response.getheader("X-Exit") == expected
    if slow:
        return s, response, response.read(65536)
    assert response.read() == expected.encode()
    response.close()
    s.close()


def associate(stack, proxy):
    ctrl, relay = socks(proxy, ("0.0.0.0", 0), 3)
    stack.enter_context(ctrl)
    udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    udp.connect(relay)
    return udp


def exchange(udp, dest, expected):
    udp.settimeout(4 if expected else 0.25)
    frame = b"\0\0\0" + endpoint(dest)
    udp.send(frame + b"udp")
    if expected:
        assert udp.recv(1500) == frame + expected.encode() + b"udp"
    else:
        try:
            udp.recv(1500)
        except socket.timeout:
            return
        raise AssertionError("blocked packet returned")


def process_exit(proc):
    # Test failures are reported without memory dumps, arguments, environment
    # or literal peer credentials. Only retain fixed fault categories and symbols.
    import re
    detail = proc.stderr.read().decode(errors="replace")
    symbols = re.findall(r'(?m)^([a-zA-Z][a-zA-Z0-9_./*-]+(?:\(\*\w+\)\.\w+)?)\(',detail)
    signals = sorted(set(re.findall(r'\bSIG[A-Z]{2,9}\b',detail)))
    # Source lines and alignment suffice for qemu-user faults. Keep addresses out.
    alignment = [int(addr,16)%4 for addr in re.findall(r'unexpected fault address (0x[0-9a-f]+)',detail)]
    locations = re.findall(r'\b([a-zA-Z0-9_]+\.go:[0-9]+)\b',detail)[:6]
    faults = [s for s in ("out of memory","invalid pointer","unexpected return pc","stack split",
                          "runtime error","unexpected fault address","unaligned","unexpected signal",
                          "concurrent map","nil pointer","not in heap","segmentation violation",
                          "corrupt","fatal error","panic:","index out of range","unexpected PC") if s in detail]
    return RuntimeError(f"core exited {proc.returncode}, faults {faults}, signals {signals}, "
                        f"alignment {alignment}, sources {locations}, frames {symbols[:16]}")


class Runner:
    def __init__(self, executable, directory, emulator=None):
        self.binary = str(pathlib.Path(executable).resolve())
        self.command = [emulator, self.binary] if emulator else [self.binary]
        self.folder = pathlib.Path(directory)
        self.ipc = "obhod-test-" + uuid.uuid4().hex if os.name == "nt" else str(self.folder / "n.sock")
        self.file = self.folder / "committed.json"
        self.state = self.folder / "state"
        self.process = None

    def write(self, obj):
        tmp = self.folder / "draft"
        tmp.write_bytes(obj if isinstance(obj, bytes) else json.dumps(obj).encode())
        os.replace(tmp, self.file)

    def start(self, *extra):
        self.process = subprocess.Popen([*self.command, "run", "-config", str(self.file), "-state", str(self.state),
                                         "-ipc", self.ipc, *extra], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(self.process.stderr.read().decode())
        started = json.loads(line)
        if started.get("result") != "running":
            self.process.wait(timeout=5)
        assert started["result"] == "running", started
        assert started["pid"] == self.process.pid
        return started

    def call(self, cmd, obj=None, code=0, args=()):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode() if obj is not None else b""
        p = subprocess.run([*self.command, cmd, "-ipc", self.ipc, *args], input=raw, capture_output=True, timeout=30)
        if p.returncode != code and self.process is not None and self.process.poll() is not None:
            raise process_exit(self.process)
        assert p.returncode == code, (cmd, p.returncode, p.stdout, p.stderr)
        assert b"redact-me" not in p.stdout + p.stderr
        return json.loads(p.stdout)

    def stop(self):
        if self.process and self.process.poll() is None:
            try:
                self.call("stop")
                assert self.process.wait(timeout=5) == 0
            finally:
                if self.process.poll() is None:
                    self.process.kill()
                    self.process.wait()


def revocation(binary, emulator=None):
    """Observe existing TCP and UDP sessions across removal, revoke, immediate block."""
    events = []
    with contextlib.ExitStack() as stack:
        runner = Runner(binary, stack.enter_context(tempfile.TemporaryDirectory()), emulator)
        exits = [serve(stack, Exit, name, events, None) for name in ("A", "B")]
        proxy = LO, port()
        target = ("192.0.2.2", 1234)
        nodes = [dict(id=n, type="socks5", server=host, port=p) for n, (host,p) in zip(("A","B"),exits)]
        candidate = dict(schema=1, revision="keep", listen="%s:%s" % proxy, final="block",
                         nodes=nodes, rules=[dict(id="lab", cidrs=["192.0.2.2/32"], target="A")])

        def tcp():
            return stack.enter_context(socks(proxy, target)[0])

        def echo(sock, name):
            sock.sendall(b"!")
            assert exact(sock, 2) == name + b"!"

        def closed(sock):
            try:
                assert sock.recv(1) == b""
            except ConnectionResetError:
                pass

        def publish(rev):
            candidate.update(base=candidate["revision"], revision=rev)
            reply = runner.call("apply", candidate)
            assert reply["result"] == "applied" and reply["pid"] == pid, reply

        runner.write(candidate)
        stack.callback(runner.stop)
        pid = runner.start()["pid"]
        a, au = tcp(), associate(stack, proxy)
        echo(a, b"A")
        exchange(au, target, "A")
        candidate["rules"][0]["target"] = "B"
        candidate["nodes"] = nodes[1:]
        publish("remove")
        b, bu = tcp(), associate(stack, proxy)
        echo(b, b"B")
        exchange(bu, target, "B")
        echo(a, b"A")
        exchange(au, target, "A")
        candidate["revoke"] = ["A"]
        publish("revoke")
        closed(a)
        for _ in range(60):
            status = runner.call("status")
            if status["oldFlows"] == 2:
                break
            time.sleep(0.05)
        assert status["oldFlows"] == 2, status
        echo(b, b"B")
        exchange(bu, target, "B")
        exchange(au, target, "B")
        candidate["rules"][0].update(target="block", immediate=True)
        publish("deny")
        closed(b)
        before = len(events)
        exchange(au, target, None)
        exchange(bu, target, None)
        socks(proxy, target, deny=True)
        assert len(events) == before and runner.call("status")["oldFlows"] == 0
        return dict(result="PASS", pid=pid, exits=events, survivingBFlows=2, blockedReceiverHits=0)


def acceptance(binary, emulator=None):
    events, gate = [], threading.Event()
    with contextlib.ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        runner = Runner(binary, folder, emulator)
        target = serve(stack, Direct, "direct", events, gate)
        packet = serve(stack, UDPDirect, "direct", events, gate)
        exits = {n: serve(stack, Exit, n, events, gate) for n in ("A", "B")}
        proxy = LO, port()

        def settings(revision, base, name):
            return dict(schema=1, revision=revision, base=base, listen="%s:%s" % proxy, final="block",
                        nodes=[dict(id=n, type="socks5", server=host, port=p) for n, (host, p) in exits.items()],
                        rules=[dict(id="test", cidrs=["127.0.0.1/32"], target=name)])

        a = settings("one", "", "A")
        b = settings("two", "one", "B")
        runner.write(a)
        stack.callback(runner.stop)
        stack.callback(gate.set)
        initial = runner.start("-watch")
        if os.name != "nt":
            assert os.stat(runner.ipc).st_mode & 0o777 == 0o600
            assert runner.state.stat().st_mode & 0o777 == 0o600
        assert runner.call("validate", b)["result"] == "valid"
        s, response, first = download(proxy, target, "A", slow=True)
        old = associate(stack, proxy)
        exchange(old, packet, "A")
        assert runner.call("plan", b)["active"] == "one"
        change = runner.call("apply", b)
        assert change["active"] == "two" and change["oldFlows"] == 2, change
        assert change["pid"] == initial["pid"] and change["started"] == initial["started"]
        timestamp = runner.state.stat().st_mtime_ns
        assert runner.call("apply", b)["result"] == "noop"
        assert runner.state.stat().st_mtime_ns == timestamp
        download(proxy, target, "B")
        exchange(old, packet, "A")
        exchange(associate(stack, proxy), packet, "B")
        bad = settings("broken", "two", "absent")
        bad["nodes"][1]["password"] = "redact-me"
        bad["nodes"][1]["username"] = "test"
        reject = runner.call("apply", bad, 2)
        assert reject["error"]["path"] == "$.rules[0].target", reject
        runner.call("apply", b'{"schema":1,', 2)
        runner.call("apply", settings("stale", "one", "A"), 3)
        download(proxy, target, "B")
        gate.set()
        digest = hashlib.sha256(first + response.read()).hexdigest()
        response.close()
        s.close()
        assert digest == hashlib.sha256(DATA).hexdigest()
        blocked = settings("deny", "two", "block")
        runner.call("apply", blocked)
        before = len(events)
        socks(proxy, target, deny=True)
        exchange(associate(stack, proxy), packet, None)
        assert len(events) == before, events
        direct = settings("free", "deny", "direct")
        runner.write(direct)
        assert runner.call("reload")["active"] == "free"
        download(proxy, target, "direct")
        exchange(associate(stack, proxy), packet, "direct")
        pending = settings("pending", "free", "A")
        pending["listen"] = "%s:%s" % (LO, port())
        staged = runner.call("apply", pending, 5)
        assert staged["pending"] == "pending" and staged["active"] == "free"
        download(proxy, target, "direct")
        stale=runner.call("apply",settings("outdated","free","A"),3)
        assert stale["pending"]=="pending" and stale["active"]=="free"
        assert runner.call("rollback", args=("-base", "pending", "-revision", "undo"))["active"] == "undo"
        assert runner.call("rollback", args=("-base", "pending", "-revision", "undo"))["result"] == "noop"
        socks(proxy, target, deny=True)
        runner.write(settings("watch", "undo", "B"))
        limit = time.monotonic() + 6
        while time.monotonic() < limit:
            time.sleep(0.25)
            live = runner.call("status")
            if live["active"] == "watch":
                break
        assert live["active"] == "watch" and live["generation"] == 6, live
        download(proxy, target, "B")
        runner.process.kill()
        runner.process.wait()
        runner.write(b'{"truncated":')
        assert runner.start()["active"] == "watch"
        download(proxy, target, "B")
        runner.stop()
        runner.file.unlink()
        assert runner.start()["active"] == "watch"
        download(proxy, target, "B")
        runner.stop()
        return dict(result="PASS", platform=platform.platform(), pid=initial["pid"], started=initial["started"],
                    switched=change, sha256=digest, length=len(DATA), exits=events,
                    blockedReceiverHits=0, rejection=reject["error"], recovered="watch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--emulator")
    options = parser.parse_args()
    report = acceptance(options.binary, options.emulator)
    if options.emulator:
        report["emulator"] = subprocess.check_output([options.emulator, "--version"], text=True).splitlines()[0]
    report["binary"] = hashlib.sha256(pathlib.Path(options.binary).read_bytes()).hexdigest()
    report["revocation"] = revocation(options.binary, options.emulator)
    print(json.dumps(report, indent=2))
