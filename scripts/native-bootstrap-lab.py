#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measure resolver work separately from the cost of replacing System TUN streams."""
import argparse
import hashlib
import http.client
import importlib
import os
from pathlib import Path
import socket
import socketserver
import struct
import sys
import threading

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]/"obhod-core"/"scripts"))
base = importlib.import_module("tcp-cost-lab")
LO = "127.0.0.1"


def answer(wire):
    # The only name this fixture knows is the synthetic endpoint. Return the
    # same address used for the numeric control and never forward a question.
    assert wire[4:12] == struct.pack("!4H", 1, 0, 0, 0)
    assert wire[12:] == b"\x04node\x04test\x00\x00\x01\x00\x01"
    header = wire[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(LO)
    return header + wire[12:] + record


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        msg, channel = self.request
        data = answer(msg)
        self.server.lab.note("udp")
        assert channel.sendto(data, self.client_address) == len(data)


class Encrypted(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        lab = self.server.lab
        with lab.tls.wrap_socket(self.request, server_side=True) as conn:
            with conn.makefile("rb") as reader:
                assert reader.readline(256) == b"POST /dns-query HTTP/1.1\r\n"
                headers = http.client.parse_headers(reader)
                assert headers.get_content_type() == "application/dns-message"
                size = int(headers["Content-Length"])
                assert 12 < size <= 4096
                data = answer(reader.read(size))
                lab.note("https")
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                             b"Connection: close\r\nContent-Length: %d\r\n\r\n" % len(data) + data)


class LocalDoH(socketserver.ThreadingTCPServer):
    request_queue_size = 128


class Bootstrap(base.Cost):
    def run(self, stack):
        self.count_lock = threading.Lock()
        self.counts = {"udp": 0, "https": 0}
        self.servers = {}
        for protocol, server_type, handler in (("udp", socketserver.UDPServer, Datagram),
                                                ("https", LocalDoH, Encrypted)):
            server = stack.enter_context(server_type((LO, 0), handler))
            server.lab = self
            server.handle_error = self.error
            self.servers[protocol] = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, args=(.1,), daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
        super().run(stack)
        assert not self.errors

    def error(self, *_):
        self.errors.append(sys.exc_info()[0].__name__)

    def note(self, method):
        with self.count_lock:
            self.counts[method] += 1

    def count(self):
        with self.count_lock:
            return self.counts.copy()

    def document(self, rev):
        doc = super().document(rev)
        method = "udp" if self.args.endpoint == "udp" else "https"
        up = dict(protocol=method, server=LO, port=self.servers[method])
        if method == "https":
            up.update(serverName="fixture.test", path="/dns-query")
        doc["dns"]["bootstrap"] = [up]
        if self.args.endpoint != "ip":
            for node in doc["nodes"]:
                node["server"] = "node.test"
        return doc

    def activity(self):
        self.record("bootstrap", endpoint=self.args.endpoint,
                    source=hashlib.sha256(HERE.read_bytes()).hexdigest())
        super().activity()
        self.record("answered", counts=self.count())

    def usage(self, mode, operation):
        before = self.count()
        super().usage(mode, operation)
        after = self.count()
        answers = {k: after[k]-v for k, v in before.items()}
        self.record("answers", mode=mode, before=before, after=after, delta=answers)
        expected = {"udp": 0, "https": 0}
        if mode == "replace" and self.args.endpoint != "ip":
            expected[self.args.endpoint] = (4 if self.args.pilot else 12)*40
        assert answers == expected, (mode, answers, expected)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--endpoint", required=True, choices=("ip", "udp", "https"))
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--replace-first", action="store_true")
    ap.set_defaults(doh=False, mode="single", window="1205", connections=80,
                    only=None, profile=None, https=True)
    if os.getenv("OBHOD_TEST_PROFILE_DIR") or os.getenv("GODEBUG"):
        ap.error("unexpected inherited diagnostics")
    base.pending.burst.exercise(ap.parse_args(), Bootstrap)
