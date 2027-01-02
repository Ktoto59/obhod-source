#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise pooled transports under rule-only updates, rotation and revocation.

All addresses are fixed loopback fixtures. The UDP observer distinguishes local
client sockets, not QUIC connection IDs. It does not parse QUIC or log payloads.
"""
import argparse
import contextlib
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import traceback

from accept import LO, Runner, associate, exact, exchange, socks

protocol = importlib.import_module("protocol-lab")
CASES = ("vless-tls", "vless-grpc-tls", "anytls", "hysteria2",
         "tuic-cubic-native", "tuic-cubic-quic-early")


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(20)
        try:
            while data := self.request.recv(1):
                self.server.events.append(self.server.label + "-tcp")
                self.request.sendall(self.server.label.encode() + data)
        except (TimeoutError, ConnectionError):
            pass


class CountOpen(protocol.CountSessions):
    def handle(self):
        try:
            super().handle()
        finally:
            self.server.closed.append(1)


def local_server(stack, handler):
    server = stack.enter_context(socketserver.ThreadingTCPServer((LO, 0), handler))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    stack.callback(server.shutdown)
    return server


class LocalUDP:
    """Map each caller socket to one new socket at the synthetic peer."""
    def __init__(self, stack, port, resets, label):
        self.listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.listener.bind((LO, 0))
        self.port = self.listener.getsockname()[1]
        self.peer = LO, port
        self.clients = {}
        self.resets = resets
        self.label = label
        self.teardown = None
        self.stop = threading.Event()
        self.error = None
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()
        stack.callback(self.close)

    def serve(self):
        replies = {}
        try:
            while not self.stop.is_set():
                ready, _, _ = select.select([self.listener, *replies], [], [], 0.05)
                for src in ready:
                    if src is self.listener:
                        try:
                            packet, addr = src.recvfrom(65536)
                        except ConnectionResetError as exc:
                            # Winsock can report ICMP from the socket just
                            # revoked on the next read of this test listener.
                            # There is no datagram to replay. Preserve the
                            # error and fail outside deliberate teardown.
                            self.resets.append([self.label, self.teardown, getattr(exc, "winerror", None)])
                            if not self.teardown or getattr(exc, "winerror", None) != 10054:
                                raise
                            continue
                        assert addr[0] == LO
                        if addr not in self.clients:
                            assert len(self.clients) < 32
                            channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            replies[channel] = addr
                            channel.connect(self.peer)
                            self.clients[addr] = channel
                        self.clients[addr].send(packet)
                    else:
                        self.listener.sendto(src.recv(65536), replies[src])
        except Exception as error:
            self.error = error
        finally:
            for channel in replies:
                channel.close()

    def close(self):
        self.stop.set()
        self.worker.join(2)
        assert not self.worker.is_alive()
        if self.error:
            raise self.error


def reserve(stack, udp=False):
    # The SOCKS control port and readiness sentinel use TCP only.
    # QUIC listeners use UDP only. Bind the actual protocol once.
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
    sock.bind((LO, 0))
    return sock.getsockname()[1]


def start_peer(stack, reference, cfg, port):
    proc = subprocess.Popen([reference, "run", "-c", str(cfg)], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def close():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                raise

    stack.callback(close)
    # Only readiness of the reference. Traffic assertions below never retry.
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError("local peer exited before readiness")
        try:
            with socket.create_connection((LO, port), .1):
                return proc
        except OSError:
            time.sleep(.04)
    raise TimeoutError("local peer readiness")


def setup(stack, reference, folder, typ, options, events, resets):
    tls = protocol.certificate(folder)
    reservations = stack.enter_context(contextlib.ExitStack())
    proxy = LO, reserve(reservations)
    blocked = stack.enter_context(socket.socket())
    blocked.bind((LO, 0))
    dest = blocked.getsockname()
    servers, rules, nodes, endpoints, closed = [], [], {}, {}, {}
    observers = {}
    quic = typ in ("tuic", "hysteria2")
    for label in "ABC":
        listen = reserve(reservations, udp=quic)
        inbound, node = protocol.peer(label, typ, options, tls, listen)
        node["id"] = "A" if label == "A" else "B"
        if os.name != "nt":
            node["tls"].pop("insecure", None)
        if quic:
            counter = LocalUDP(stack, listen, resets, label)
            observers[label] = counter
            endpoints[label] = counter.clients
            node["port"] = counter.port
        else:
            counter = local_server(stack, CountOpen)
            counter.accepted, counter.port, counter.closed = [], listen, []
            endpoints[label] = counter.accepted
            closed[label] = counter.closed
            node["port"] = counter.server_address[1]
        servers.append(inbound)
        nodes[label] = node
        echo = local_server(stack, Echo)
        echo.label, echo.events = label, events
        udp = protocol.sink(stack, "udp", label, events, None)
        for net, port in [("tcp", echo.server_address[1]), ("udp", udp)]:
            rules.append(dict(inbound=[label], network=net, action="route", outbound="sink",
                              override_address=LO, override_port=port))
    ready = reserve(reservations)
    servers.append(dict(tag="ready", type="http", listen=LO, listen_port=ready,
                        users=[dict(username="fixture", password=os.urandom(16).hex())]))
    cfg = folder/"peer.json"
    cfg.write_text(json.dumps(dict(log=dict(disabled=True), inbounds=servers,
                                   outbounds=[dict(type="direct", tag="sink")], route=dict(rules=rules))))
    reservations.close()
    peer = start_peer(stack, reference, cfg, ready)
    if os.name != "nt":
        previous = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = tls["certificate_path"]
        if previous is None:
            stack.callback(os.environ.pop, "SSL_CERT_FILE")
        else:
            stack.callback(os.environ.__setitem__, "SSL_CERT_FILE", previous)
    return proxy, dest, peer, nodes, endpoints, closed, observers


def run(binary, reference, result, typ, options):
    with contextlib.ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        events = result["events"]
        proxy, dest, peer, nodes, endpoints, finished, observers = setup(
            stack, reference, folder, typ, options, events, result["observerResets"])
        runner = Runner(binary, folder)
        held = contextlib.ExitStack()
        active = "r0"
        generation = 1

        def config(rev, base, available, selected, extra=0, revoke=()):
            return dict(schema=1, revision=rev, base=base, listen="%s:%s" % proxy, final="block",
                        nodes=[nodes[label] for label in available], revoke=list(revoke),
                        groups=[dict(id="g", members=[nodes[label]["id"] for label in available],
                                     selected=selected)],
                        rules=[dict(id="guard", cidrs=["192.0.2.%d/32" % (1 + extra)], target="block"),
                               dict(id="test", cidrs=[LO + "/32"], target="g")])

        def apply(available, selected, *, extra=0, revoke=(), same=False):
            nonlocal active, generation
            index = 1 + len(result["updates"])
            rev = f"r{index}"
            reply = runner.call("apply", config(rev, active, available, selected, extra, revoke))
            if not same:
                generation += 1
                active = rev
            assert reply["result"] == ("noop" if same else "applied")
            assert reply["pid"] == origin["pid"] and reply["started"] == origin["started"]
            assert reply["active"] == active and reply["generation"] == generation
            result["updates"].append(dict(id=active, generation=generation, selected=selected,
                                          action=reply["result"], old=reply["oldFlows"]))

        def point(label):
            result["observations"][label] = {k: len(v) for k, v in endpoints.items()}

        def teardown(labels, phase):
            for k in labels:
                if k in observers:
                    observers[k].teardown = phase

        def check_retired(labels):
            if not finished:
                return
            # Observe shutdown, without retrying the application request.
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if all(len(finished[k]) == len(endpoints[k]) for k in labels):
                    break
                time.sleep(.03)
            for k in labels:
                result["closed"][k] = len(finished[k])
                assert len(finished[k]) == len(endpoints[k]) > 0

        def check(conn, name):
            before = len(events)
            conn.sendall(b".")
            assert exact(conn, 2) == name.encode() + b"."
            assert events[before:] == [name + "-tcp"]

        def packet(udp, name):
            before = len(events)
            exchange(udp, dest, name)
            assert events[before:] == [name + "-udp"]

        def pair(name):
            conn = held.enter_context(socks(proxy, dest)[0])
            check(conn, name)
            udp = associate(held, proxy)
            packet(udp, name)
            return conn, udp

        def closed(conn):
            try:
                assert conn.recv(1) == b""
            except ConnectionResetError:
                pass

        runner.write(config(active, "", "AB", "A"))
        stack.callback(runner.stop)
        stack.enter_context(held)
        origin = runner.start()
        a, au = pair("A")
        point("initial")
        for i in range(1, 5):
            apply("AB", "A", extra=i)
            with socks(proxy, dest)[0] as first:
                check(first, "A")
            check(a, "A")
            packet(au, "A")
        apply("AB", "A", extra=4, same=True)
        point("unchanged")
        if typ in ("tuic", "hysteria2"):
            assert len(endpoints["A"]) == result["observations"]["initial"]["A"] == 1
        apply("AB", "B")
        b, bu = pair("B")
        check(a, "A")
        packet(au, "A")
        apply("AC", "B")
        c, cu = pair("C")
        check(b, "B")
        packet(bu, "B")
        check(a, "A")
        packet(au, "A")
        point("rotated")
        teardown("A", "revoke-A")
        apply("C", "B", revoke=["A"])
        closed(a)
        packet(au, "C")
        check(b, "B")
        packet(bu, "B")
        check(c, "C")
        packet(cu, "C")
        check_retired("A")
        point("revokedA")
        teardown("A", None)
        apply("AC", "A")
        new, nu = pair("A")
        point("newA")
        assert len(endpoints["A"]) > result["observations"]["revokedA"]["A"]
        teardown("BC", "revoke-B")
        apply("A", "A", revoke=["B"])
        closed(b)
        closed(c)
        check(new, "A")
        for assoc in [au, bu, cu, nu]:
            packet(assoc, "A")
        check_retired("BC")
        point("revokedB")
        held.close()
        time.sleep(1)
        status = runner.call("status", args=("-metrics",))
        assert status["active"] == active and status["pid"] == origin["pid"]
        assert status["oldFlows"] == status["tcp"] == status["udp"] == 0
        result["drained"] = status["metrics"]
        assert result["drained"]["oldGenerations"] == result["drained"]["heldOutbounds"] == 0
        assert peer.poll() is None
        teardown("A", "stop")
        runner.stop()
        check_retired("A")
        assert runner.process.returncode == 0
        result.update(exit=runner.process.returncode, revokedTCP=3, pid=origin["pid"])
    result["result"] = "PASS"


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("binary", type=Path)
    cli.add_argument("reference", type=Path)
    cli.add_argument("out", type=Path)
    args = cli.parse_args()
    if not __debug__ or args.out.exists():
        raise ValueError("use assertions and a fresh file")
    binary, reference = args.binary.resolve(), args.reference.resolve()
    cap = json.loads(subprocess.check_output([binary, "capabilities"]))
    tests = {k: (t, o) for k, t, o in protocol.cases(cap) if k in CASES}
    assert set(tests) == set(CASES)
    report = dict(result="INCOMPLETE", binary=sha256(binary.read_bytes()).hexdigest(),
                  peer=sha256(reference.read_bytes()).hexdigest(), cases=[],
                  tls="protocol-lab loopback fixture" if os.name == "nt" else "temporary process root")
    for tag in CASES:
        entry = dict(name=tag, result="INCOMPLETE", events=[], observations={}, closed={},
                     observerResets=[], updates=[])
        report["cases"].append(entry)
        try:
            run(binary, reference, entry, *tests[tag])
        except Exception as exc:
            entry.update(result="FAIL", error=type(exc).__name__)
            entry["location"] = [(Path(f.filename).name, f.lineno) for f in traceback.extract_tb(exc.__traceback__)]
        finally:
            args.out.write_text(json.dumps(report, indent=2) + "\n")
            print(tag, entry["result"], entry.get("location"), flush=True)
    passed = all(t["result"] == "PASS" for t in report["cases"])
    report["result"] = "PASS" if passed else "FAIL"
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
