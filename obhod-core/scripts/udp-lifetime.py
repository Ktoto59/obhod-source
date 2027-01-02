#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real-time UDP expiry check. Synthetic DNS and STUN endpoints never forward."""
import contextlib
import hashlib
import importlib
from pathlib import Path
import platform
import select
import socket
import socketserver
import struct
import tempfile
import threading
import time

from accept import LO, Runner, associate, decode, endpoint, exact, port, serve

dns = importlib.import_module("dns-lab")
dns1, dns2, stun = (LO, 53), ("127.0.0.2", 53), (LO, 3478)
clock = time.monotonic


def binding_reply(payload, mapped_ip="192.0.2.7"):
    # IPv4 STUN Binding with a synthetic XOR-MAPPED-ADDRESS on a test network.
    cookie = 0x2112A442
    kind, size, marker = struct.unpack("!HHI", payload[:8])
    assert marker == cookie and kind == 1 and len(payload) == size+20
    address = int.from_bytes(socket.inet_aton(mapped_ip), 'big')
    mapped = struct.pack("!HHHHI", 0x20, 8, 1, 49000 ^ (cookie >> 16), address ^ cookie)
    return struct.pack("!HHI", 0x101, len(mapped), cookie)+payload[8:20]+mapped


def packet(dst, quiet=False):
    if dst == stun:
        query = bytes.fromhex("000100002112a442")+b"ObhodTestICE"
        return query, binding_reply(query)
    assert dst in (dns1, dns2)
    q = dns.question("quiet.test" if quiet else "regular.test")
    return q, dns.answer(q)


class Sink(socketserver.BaseRequestHandler):
    def answer(self, dst, body):
        quiet = body == dns.question("quiet.test")
        query, reply = packet(dst, quiet)
        assert body == query
        self.server.events.append((self.server.name, dst, quiet))
        if quiet:
            self.server.gate.set()
            return None
        return reply

    def handle(self):
        ctrl = self.request
        ctrl.settimeout(5)
        header = exact(ctrl, 2)
        assert header[0] == 5 and 0 in exact(ctrl, header[1])
        ctrl.sendall(b"\5\0")
        request = exact(ctrl, 4)
        assert request[:3] == b"\5\3\0" and request[3] in (1, 4)
        exact(ctrl, 6 if request[3] == 1 else 18)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind((LO, 0))
            ctrl.sendall(b"\5\0\0" + endpoint(relay.getsockname()))
            while True:
                ready = select.select([ctrl, relay], [], [], 35)[0]
                if ctrl in ready or not ready:
                    return
                frame, addr = relay.recvfrom(2048)
                dst = decode(frame[3:10])
                reply = self.answer(dst, frame[10:])
                if reply is not None:
                    relay.sendto(frame[:10]+reply, addr)


def run(binary, emulator=None):
    events, quiet_seen = [], threading.Event()
    with contextlib.ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        runner = Runner(binary, folder, emulator)
        exits = {n: serve(stack, Sink, n, events, quiet_seen) for n in "AB"}
        proxy = LO, port()

        def config(rev, base, name):
            return dict(schema=1, revision=rev, base=base, mode="local-proxy", listen="%s:%d" % proxy,
                        limits=dict(udpIdle=35), final="block",
                        nodes=[dict(id=n, type="socks5", server=host, port=p) for n, (host, p) in exits.items()],
                        rules=[dict(id="only-test", cidrs=["127.0.0.0/8"], ports=[53,3478], target=name)])

        runner.write(config("one", "", "A"))
        stack.callback(runner.stop)
        initial = runner.start()
        start = clock()
        samples = []

        def traffic(udp, dst, label, quiet=False):
            header = b"\0\0\0" + endpoint(dst)
            query, reply = packet(dst, quiet)
            before = len(events)
            udp.settimeout(4)
            udp.send(header+query)
            if quiet:
                assert quiet_seen.wait(4)
            else:
                assert udp.recv(2048) == header+reply
            assert events[before:] == [(label, dst, quiet)], events

        def wait(seconds):
            time.sleep(max(0, start+seconds-clock()))

        def check(count, target=None):
            before = clock()-start
            state = runner.call("status")
            after = clock()-start
            assert state["active"] == "two" and state["pid"] == initial["pid"]
            assert state["started"] == initial["started"] and state["generation"] == 2
            samples.append(dict(at=round(after,3), before=round(before,3), target=target,
                                udp=state["udp"], old=state["oldFlows"]))
            if target is not None and (before < target or after >= target+1):
                raise TimeoutError("missed UDP expiry measurement window", samples)
            assert state["oldFlows"] == count, samples

        with contextlib.ExitStack() as live:
            old = associate(live, proxy)
            source = old.getsockname()
            for dest in (dns1, dns2, stun):
                traffic(old, dest, "A")
            start = clock()
            result = runner.call("apply", config("two", "one", "B"))
            assert result["result"] == "applied" and result["oldFlows"] == 3
            with contextlib.ExitStack() as fresh:
                traffic(associate(fresh, proxy), dns1, "B")
            wait(6)
            # A one-way datagram must refresh the write side even without a reply.
            traffic(old, dns1, "A", quiet=True)
            refreshed = clock()-start
            wait(9)
            check(3, 9)
            wait(11)
            check(2, 11)
            traffic(old, dns2, "B")
            wait(refreshed+9)
            check(2, refreshed+9)
            wait(refreshed+11)
            check(1, refreshed+11)
            traffic(old, dns1, "B")
            traffic(old, stun, "A")
            assert source == old.getsockname()
        deadline = clock()+4
        while runner.call("status")["udp"] != 0:
            if clock() > deadline:
                raise TimeoutError("association was not released")
            time.sleep(.05)
        check(0)
        runner.stop()
        return dict(result="PASS", binary=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                    platform=platform.platform(), pid=initial["pid"], sameSource=True,
                    refreshedAt=round(refreshed,3), events=events, samples=samples)


if __name__ == "__main__":
    dns.run_cli(run)
