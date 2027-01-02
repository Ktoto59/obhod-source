#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Separate transport setup, established streams and DNS fan-out on System TUN.

Only two synthetic local exits and local UDP or DoH responders are used. There
is no input from a running router and no access to the host network.
"""
import argparse
import collections
import contextlib
import http.client
import importlib
import os
from pathlib import Path
import queue
import select
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time

from accept import LO, exact

burst = importlib.import_module("burst-lab")
home = burst.home


def header(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        part = conn.recv(2048)
        assert part and len(data) < 8192
        data += part
    return data.split(b"\r\n", 1)[0]


class HTTPSFixture(home.Receiver):
    # Respond only to the two fixed test destinations. No forwarding.
    def handle(self):
        server = self.server
        self.request.settimeout(10)
        with server.tls.wrap_socket(self.request, server_side=True) as stream:
            line = header(stream)
            probe = line == ("CONNECT %s:%d HTTP/1.1" % home.PROBE).encode()
            assert probe or line == ("CONNECT %s:%d HTTP/1.1" % burst.tun.TARGET).encode()
            stream.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            if probe:
                with server.lock:
                    server.attempts += 1
                assert header(stream).startswith(b"GET /probe ")
                with server.lock:
                    server.probes += 1
                stream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                return
            server.arrivals.append(server.mark)
            stream.sendall(server.mark.encode())
            while data := stream.recv(65536):
                stream.sendall(data)


class DoH(socketserver.BaseRequestHandler):
    """All questions wait at a barrier. Only server zero sends an answer."""
    def handle(self):
        server = self.server
        self.request.settimeout(5)
        with server.tls.wrap_socket(self.request, server_side=True) as conn:
            with conn.makefile("rb") as request:
                assert request.readline(256).strip() == b"POST /dns-query HTTP/1.1"
                headers = http.client.parse_headers(request)
                assert headers.get_content_type() == "application/dns-message"
                length = int(headers["Content-Length"])
                assert 12 < length <= 4096
                message = request.read(length)
                assert len(message) == length
                ready = threading.Event()
                server.pending.put((message, ready))
                if server.winner:
                    assert ready.wait(4)
                    body = home.dns.answer(message)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                                 b"Connection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                else:
                    # A losing exchange has no reply. The client must close it.
                    try:
                        assert request.read(1) == b""
                    except ConnectionResetError:
                        pass
                server.completed.put(message)


class Resolver(socketserver.ThreadingTCPServer):
    request_queue_size = 256

    def __init__(self, tls, winner):
        self.tls, self.winner = tls, winner
        self.pending, self.completed = queue.Queue(), queue.Queue()
        self.failed = threading.Event()
        super().__init__((LO, 0), DoH)

    def handle_error(self, request, client_address):
        self.failed.set()
        super().handle_error(request, client_address)


class Pending(burst.Burst):
    def snapshot(self, phase, idle=False):
        state = super().snapshot(phase, idle)
        # Local synthetic process only. Keep counts, never descriptor targets.
        classes = collections.Counter()
        for handle in (Path("/proc") / str(self.runner.process.pid) / "fd").iterdir():
            try:
                kind = os.readlink(handle).partition(":")[0]
            except FileNotFoundError:
                classes["closed"] += 1
                continue
            classes[kind if kind in {"pipe", "socket", "anon_inode"} else "other"] += 1
        self.record("handles", phase=phase, classes=classes)
        return state

    def run(self, stack):
        self.baseline, self.cohorts, self.extra = {
            "1113": (77, (4, 4, 4), 86),
            "1205": (61, (3, 3, 2), 86),
            "0816": (111, (2, 2), 57),
        }[self.args.window]
        self.previous = sum(self.cohorts)
        if self.args.https or self.args.doh:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            cert, key = tmp / "local.pem", tmp / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=fixture.test", "-addext", "subjectAltName=DNS:fixture.test",
                            "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
            # Only this disposable test process and its children. No system trust changes.
            os.environ["SSL_CERT_FILE"] = str(cert)
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(cert, key)
        self.resolvers = []
        for i in range(1 if self.args.mode == "single" else self.args.servers):
            if self.args.doh:
                httpd = stack.enter_context(Resolver(self.tls, i == 0))
                threading.Thread(target=httpd.serve_forever, args=(.05,), daemon=True).start()
                stack.callback(httpd.shutdown)
                self.resolvers.append(httpd)
                continue
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((LO, 0))
            sock.settimeout(2)
            self.resolvers.append(sock)
        super().run(stack)

    def listen(self, stack, label, addr):
        server = super().listen(stack, label, addr)
        if self.args.https and label in ("A", "B"):
            server.tls = self.tls
            server.RequestHandlerClass = HTTPSFixture
        return server

    def document(self, rev):
        result = super().document(rev)
        if self.args.https:
            for node in result["nodes"]:
                node.update(type="http", tls={"serverName": "fixture.test"})
        if self.args.doh:
            upstream = [dict(server=LO, protocol="https", port=s.server_address[1],
                             serverName="fixture.test", path="/dns-query") for s in self.resolvers]
        else:
            upstream = [dict(server=LO, protocol="udp", port=s.getsockname()[1]) for s in self.resolvers]
        result["dns"].update(mode=self.args.mode, direct=upstream, proxy=upstream)
        return result

    def setup_connections(self, count):
        # Pause the test peer before its handshake. Each arrival is a
        # real pending dial and already counted as TCP by Engine.Acquire.
        label = "AB"[self.revision % 2]
        receiver = self.peers[label]
        handler = receiver.RequestHandlerClass
        arrived = threading.Condition()
        resume = threading.Event()
        total = 0

        class Held(handler):
            def handle(self):
                nonlocal total
                with arrived:
                    total += 1
                    arrived.notify_all()
                if not resume.wait(6):
                    raise TimeoutError("test receiver was never released")
                super().handle()

        with contextlib.ExitStack() as stack:
            receiver.RequestHandlerClass = Held
            first = time.monotonic()
            try:
                connections = [stack.enter_context(socket.create_connection(burst.tun.TARGET, 4))
                               for _ in range(count)]
                with arrived:
                    assert arrived.wait_for(lambda: total >= count, 3), total
                self.record("waiting", accepted=total, seconds=time.monotonic() - first)
                trial = self.snapshot("tcp-handshake")
                assert total == count and trial["tcp"] == self.baseline + count
                assert trial["oldFlows"] == self.previous
            finally:
                receiver.RequestHandlerClass = handler
                resume.set()
            for conn in connections:
                assert exact(conn, 1) == label.encode()
            self.record("connected", accepted=count, exit=label)
            assert self.snapshot("tcp-established")["tcp"] == self.baseline + count

    def dns_load(self, count):
        # No client retries. Hold each response in the local provider sockets
        # until all destinations have received their own set of questions.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            questions = {}
            for i in range(count):
                q = home.dns.question(f"test-{count}-{i}.query.test")
                questions[i.to_bytes(2, "big")] = q[2:]
            start = time.monotonic()
            for key, data in questions.items():
                client.sendto(key + data, self.stub)
            packets = []
            for i, provider in enumerate(self.resolvers):
                if self.args.doh:
                    batch = [provider.pending.get(timeout=4) for _ in range(count)]
                else:
                    batch = [provider.recvfrom(4096) for _ in range(count)]
                packets.append(batch)
                sent = {payload[12:payload.index(b"\0", 12) + 5].lower() for payload, _ in batch}
                assert sent == {q[10:].lower() for q in questions.values()}, (i, len(sent))
                self.record("upstream", index=i, questions=count, seconds=time.monotonic() - start)
                if i == 0:
                    self.snapshot(f"dns-{count}-first")
            state = self.snapshot(f"dns-{count}-all")
            assert state["tcp"] == self.baseline and state["udp"] == 0 and state["oldFlows"] == self.previous
            # Only the first provider responds. Others must be cancelled and
            # release their sockets and admission slots on the winning reply.
            for question, addr in packets[0]:
                if self.args.doh:
                    addr.set()
                else:
                    self.resolvers[0].sendto(home.dns.answer(question), addr)
            expected = questions.copy()
            for _ in range(count):
                answer, peer = client.recvfrom(4096)
                assert peer == self.stub
                original = expected.pop(answer[:2])
                assert answer[12:len(original) + 2].lower() == original[10:].lower()
                assert answer[3] & 15 == 0 and answer[6:8] == b"\0\1"
                assert socket.inet_aton("192.0.2.7") in answer[len(original) + 2:]
            assert not expected and not select.select([client], [], [], 0)[0]
            self.record("answered", count=count, attempts=count * len(packets),
                        seconds=time.monotonic() - start)
            time.sleep(.15)
            if self.args.doh:
                for provider, batch in zip(self.resolvers, packets):
                    closed = [provider.completed.get(timeout=2) for _ in batch]
                    assert sorted(closed) == sorted(q for q, _ in batch)
                    assert provider.pending.empty() and not provider.failed.is_set()
                self.record("cancelled", losers=count*(len(packets)-1), winners=count)
            else:
                assert not select.select(self.resolvers, [], [], 0)[0], "additional upstream requests"
            self.snapshot(f"dns-{count}-released")

    def activity(self):
        self.record("model", mode=self.args.mode, upstreams=len(self.resolvers), window=self.args.window,
                    transport="https" if self.args.https else "socks5",
                    resolver="https" if self.args.doh else "udp")
        with contextlib.ExitStack() as stack:
            held = []
            for size in self.cohorts:
                held.extend(self.open_flow(stack) for _ in range(size))
                self.change()
            held.extend(self.open_flow(stack) for _ in range(self.baseline - self.previous))
            time.sleep(.2)
            base = self.snapshot("steady")
            assert base["tcp"] == self.baseline and base["oldFlows"] == self.previous
            assert base["metrics"]["oldGenerations"] == len(self.cohorts)
            self.setup_connections(self.extra)
            time.sleep(.4)
            assert self.snapshot("tcp-released")["tcp"] == self.baseline
            self.dns_load(60)
            self.dns_load(64)
            for i, conn in enumerate(held):
                token = b"original-" + bytes([i]) + home.CHUNK
                conn.sendall(token)
                assert exact(conn, len(token)) == token
                self.totals["usefulBytes"] += len(token)
            self.record("verified", held=len(held), queries=124)
            self.snapshot("before-close")
        time.sleep(.5)
        self.snapshot("released", idle=True)
        time.sleep(.5 if self.args.pilot else 5)
        self.snapshot("idle", idle=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("binary", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--mode", choices=("single", "parallel", "balanced"), required=True)
    cli.add_argument("--https", action="store_true")
    cli.add_argument("--doh", action="store_true", help="local TLS-verified DNS responders")
    cli.add_argument("--servers", type=int, choices=(2, 3, 4), default=3)
    cli.add_argument("--window", choices=("1113", "1205", "0816"), default="1113",
                     help="preset for simultaneous TCP and retained cohorts, no device data required")
    cli.add_argument("--pilot", action="store_true")
    burst.exercise(cli.parse_args(), Pending)
