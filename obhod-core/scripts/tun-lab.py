#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Use unshare -n. This script refuses the host namespace and populated labs."""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading

from accept import DATA, Exit, LO, Runner, port, serve

TARGET = ("198.51.100.77", 8443)
IFACE = "obhod-lab"


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True)


def snapshot():
    return {key: ip(*key.split()) for key in ("-4 rule", "-6 rule", "-4 route show table all", "-6 route show table all")}


def check_isolation():
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("use unshare -n")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected an empty non-host namespace")
    ip("link", "set", "lo", "up")


def request(expected, slow=False, timeout=5):
    sock = socket.create_connection(TARGET, timeout)
    sock.sendall(b"GET " + (b"/slow" if slow else b"/") + b" HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")
    r = http.client.HTTPResponse(sock)
    r.begin()
    assert r.getheader("X-Exit") == expected
    if slow:
        return sock, r, r.read(65536)
    assert r.read() == expected.encode()
    r.close()
    sock.close()


def send(sock, expected):
    sock.settimeout(4)
    sock.sendto(b"probe", TARGET)
    got, remote = sock.recvfrom(1024)
    assert got == expected.encode() + b"probe" and remote == TARGET, (got, remote)


def main(binary, mode):
    check_isolation()
    ip("route", "add", "blackhole", "203.0.113.0/24", "table", "333")
    ip("rule", "add", "priority", "9170", "to", "203.0.113.0/24", "lookup", "333")
    before = snapshot()
    events, gate = [], threading.Event()
    with contextlib.ExitStack() as stack:
        runner = Runner(binary, stack.enter_context(tempfile.TemporaryDirectory()))
        exits = {n: serve(stack, Exit, n, events, gate) for n in ("A", "B")}
        setup = dict(schema=1, listen="%s:%s" % (LO, port()), mode="tun", final="block",
                     tun=dict(name=IFACE, stack=mode, addresses=["172.19.0.1/30"], routes=["198.51.100.0/24"]),
                     nodes=[dict(id=n, type="socks5", server=host, port=p) for n, (host, p) in exits.items()])

        def config(revision, base, name):
            return dict(**setup, revision=revision, base=base, rules=[dict(id="dest", cidrs=["198.51.100.0/24"], target=name)])

        runner.write(config("a", "", "A"))
        stack.callback(runner.stop)
        stack.callback(gate.set)
        initial = runner.start()
        index = socket.if_nametoindex(IFACE)
        start_net = snapshot()
        assert IFACE in ip("route", "get", TARGET[0])
        sock, response, first = request("A", True)
        old = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        send(old, "A")
        applied = runner.call("apply", config("b", "a", "B"))
        assert applied["oldFlows"] == 2 and applied["active"] == "b", applied
        assert index == socket.if_nametoindex(IFACE)
        assert applied["pid"] == initial["pid"] and applied["started"] == initial["started"]
        request("B")
        send(old, "A")
        send(stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)), "B")
        rejected = runner.call("apply", config("bad", "b", "missing"), 2)
        assert rejected["active"] == "b"
        request("B")
        gate.set()
        checksum = hashlib.sha256(first + response.read()).hexdigest()
        response.close()
        sock.close()
        assert checksum == hashlib.sha256(DATA).hexdigest()
        changed = snapshot()
        runner.stop()
        assert IFACE not in dict(socket.if_nameindex()).values()
        after = snapshot()
        assert before == after, (before, after)
        assert start_net == changed, (start_net, changed)
        return dict(result="PASS", mode=mode, binary=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                    ifindex=index, applied=applied, sha256=checksum, exits=events,
                    before=before, running=start_net, changed=changed, after=after)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("--stack", choices=["system", "gvisor", "mixed"], default="system")
    args = p.parse_args()
    print(json.dumps(main(args.binary, args.stack), indent=2))
