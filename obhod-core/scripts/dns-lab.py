#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""No upstream traffic. SOCKS exits implement a synthetic DNS provider."""
import concurrent.futures
import contextlib
import hashlib
import json
import os
import pathlib
import platform
import select
import socket
import socketserver
import struct
import tempfile
import threading
from accept import LO, Runner, download, endpoint, exact, port, serve, send_http


def question(name, kind=1):
    return (struct.pack("!HHHHHH", 77, 0x100, 1, 0, 0, 0)
            + b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
            + b"\0" + struct.pack("!HH", kind, 1))


def answer(wire):
    # Ignore EDNS options added by a forwarding dnsmasq.
    wire = wire[:wire.index(b'\0',12)+5]
    kind = struct.unpack("!H", wire[-4:-2])[0]
    code = 3 if b"absent" in wire else 5 if b"denied" in wire else 0
    data = socket.inet_pton(socket.AF_INET6, "2001:db8::7") if kind == 28 else socket.inet_aton("192.0.2.7")
    rr = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 30, len(data)) + data
    return wire[:2] + struct.pack("!HHHHH", 0x8180 | code, 1, 0 if code else 1, 0, 0) + wire[12:] + (b"" if code else rr)


def lookup(stub, name, kind=1, tcp=False, code=0):
    q = question(name, kind)
    if tcp:
        with socket.create_connection(stub, 6) as c:
            c.sendall(struct.pack("!H", len(q)) + q)
            data = exact(c, int.from_bytes(exact(c, 2), "big"))
            assert c.recv(1) == b"", "parked DNS/TCP after response"
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(6)
            c.sendto(q, stub)
            data, addr = c.recvfrom(4096)
            assert addr == stub
    assert data[:2] == q[:2] and data[3] & 15 == code, (data, name, code)
    if code:
        assert data[6:8] == b"\0\0"
        return None
    assert data[6:8] == b"\0\1", data
    # A forwarding resolver can append an OPT record after the answer.
    offset = len(q)
    assert data[12:offset].lower() == q[12:].lower(),data
    if data[offset] & 0xc0 == 0xc0:
        offset += 2
    else:
        offset = data.index(b'\0',offset)+1
    rrtype, rrclass, _, size = struct.unpack('!HHIH',data[offset:offset+10])
    assert (rrtype,rrclass,size) == (kind,1,16 if kind == 28 else 4),data
    return socket.inet_ntop(socket.AF_INET6 if kind == 28 else socket.AF_INET,data[offset+10:offset+10+size])


class DNSExit(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        assert exact(sock, 3) == b"\5\1\0"
        sock.sendall(b"\5\0")
        header = exact(sock, 4)
        if header[3] == 3:
            name = exact(sock, exact(sock, 1)[0]).decode()
            exact(sock, 2)
            assert header[1] == 1
            self.server.events.append((self.server.name, name))
            sock.sendall(b"\5\0\0" + endpoint(self.server.server_address))
            send_http(sock, self.server.name, self.server.gate)
            return
        exact(sock, 18 if header[3] == 4 else 6)
        assert header[1] == 3
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((LO, 0))
            sock.sendall(b"\5\0\0" + endpoint(udp.getsockname()))
            udp.settimeout(4)
            frame, peer = udp.recvfrom(8192)
            offset = 10 if frame[3] == 1 else 22
            request = frame[offset:]
            if b"delayed" in request:
                self.server.events.append((self.server.name, "delayed"))
                self.server.gate.wait(5)
            udp.sendto(frame[:offset] + answer(request), peer)


def main(binary, emulator=None):
    gate = threading.Event()
    events = []
    with contextlib.ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        runner = Runner(binary, folder, emulator)
        exits = {n: serve(stack, DNSExit, n, events, gate) for n in ("A", "B")}
        v4 = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        v6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
        v4.bind((LO, 0))
        v6.bind(("::1", 0))
        proxy, stub = (LO, port()), (LO, port())

        def settings(rev, base, node):
            upstream = v4.getsockname() if node == "A" else v6.getsockname()
            member = dict(server=upstream[0], port=upstream[1], protocol="udp")
            return dict(schema=1, revision=rev, base=base, listen="%s:%d" % proxy, final="direct",
                        nodes=[dict(id=n, type="socks5", server=addr, port=p) for n, (addr, p) in exits.items()],
                        dns=dict(listen="%s:%d" % stub, ttl=17, cache=32, ipv6=True,
                                 fakePath=str(pathlib.Path(folder) / "fake.db"), direct=[member], proxy=[member]),
                        rules=[dict(id="private-dns", domains=["test"], target=node)])

        runner.write(settings("a", "", "A"))
        stack.callback(runner.stop)
        stack.callback(gate.set)
        start = runner.start()
        lookup(stub, "absent.test", code=3)
        lookup(stub, "denied.test", code=5)
        ip = lookup(stub, "first.test")
        assert ip == "198.18.0.1", ip
        assert lookup(stub, "first.test", 28) == "2001:2::1"
        download(proxy, (ip, 80), "A")
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
            tasks = [executor.submit(lookup, stub, "first.test", 1, True) for _ in range(12)]
            assert [f.result() for f in tasks] == [ip] * 12
            delayed = executor.submit(lookup, stub, "delayed.test", 1, False, 2)
            import time
            deadline = time.monotonic() + 3
            while ("A", "delayed") not in events and time.monotonic() < deadline:
                time.sleep(0.01)
            assert ("A", "delayed") in events
            switched = runner.call("apply", settings("b", "a", "B"))
            gate.set()
            delayed.result()
        assert switched["pid"] == start["pid"] and switched["active"] == "b"
        download(proxy, (ip, 80), "B")
        assert lookup(stub, "first.test", 28) == "2001:2::1"
        assert lookup(stub, "second.test") == "198.18.0.2"
        runner.process.kill()
        runner.process.wait()
        assert runner.start()["active"] == "b"
        assert lookup(stub, "third.test") == "198.18.0.3"
        assert lookup(stub, "first.test") == ip
        download(proxy, (ip, 80), "B")
        missing = settings("c", "b", "B")
        missing["nodes"][1]["port"] = port()
        runner.call("apply", missing)
        lookup(stub, "offline.test", code=2)
        assert not select.select([v4, v6], [], [], 0.1)[0], "unprotected DNS traffic"
        runner.stop()
        assert ("A", "first.test") in events and events.count(("B", "first.test")) == 2
        return dict(result="PASS", platform=platform.platform(), observed=events, first=ip,
                    tcpClosed=12, unprotectedLoopbackPackets=0, recoveredCursor=3)


def run_cli(test):
    import argparse
    if not __debug__:
        raise RuntimeError("enable assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("--emulator", type=pathlib.Path)
    args = parser.parse_args()
    report = test(args.binary, args.emulator)
    report["binary"] = hashlib.sha256(args.binary.read_bytes()).hexdigest()
    if args.emulator:
        report["emulator"] = args.emulator.name
        report["emulatorSHA256"] = hashlib.sha256(args.emulator.read_bytes()).hexdigest()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    run_cli(main)
