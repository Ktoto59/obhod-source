#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A separate synthetic System TUN burst in a new Linux network namespace.

Use only counts and load levels. No device input, addresses or user traffic.
The receiving SOCKS servers, DNS and the client live in the same isolated VM.
"""
import argparse
import contextlib
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import traceback

from accept import LO, Runner, exact, port
from benchmark import UDPDNS

home = importlib.import_module("household-lab")
tun = importlib.import_module("tun-lab")
# Private fixture in this process. Traffic reaches this documentation address
# only through the test TUN, which sends it to one of two loopback receivers.
home.TARGET = tun.TARGET


def link_counters(index):
    # A private network namespace does not imply a private sysfs mount.
    # Query the namespace that opened the flows and require the same link.
    begin = time.monotonic_ns()
    link, = json.loads(tun.ip("-j", "-s", "link", "show", "dev", tun.IFACE))
    if link["ifindex"] != index or link["ifname"] != tun.IFACE:
        raise ValueError("test TUN replaced")
    values = {f"{side}_{key}": link["stats64"][side][key]
              for side in ("tx", "rx") for key in ("bytes", "packets", "errors", "dropped")}
    return dict(index=index, mtu=link["mtu"], txqlen=link["txqlen"],
                readUs=(time.monotonic_ns()-begin)//1000, **values)


class Burst(home.Soak):
    def document(self, rev):
        doc = super().document(rev)
        doc.update(mode="tun", tun=dict(name=tun.IFACE, stack="system",
                                       addresses=["172.19.0.1/30"], routes=["198.51.100.0/24"]))
        doc["rules"].insert(0, dict(id="burst", cidrs=["198.51.100.0/24"], target="AB"[rev % 2]))
        if self.args.pilot:
            doc["limits"] = {"udpIdle": 5}
        return doc

    def open_flow(self, stack, address=tun.TARGET):
        if address != tun.TARGET:
            return super().open_flow(stack, address)
        expected = "AB"[self.revision % 2]
        self.arrivals.clear()
        sock = stack.enter_context(socket.create_connection(address, timeout=5))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        received = exact(sock, 1).decode()
        self.record("connect", expected=expected, actual=received, receiver=list(self.arrivals))
        assert received == expected and list(self.arrivals) == [expected]
        self.totals["tcp"] += 1
        return sock

    def datagram(self, sock, label, n):
        data = n.to_bytes(4, "big") + bytes(range(252))
        sock.sendto(data, tun.TARGET)
        result, remote = sock.recvfrom(1024)
        assert result == label.encode() + data and remote == tun.TARGET
        self.totals["udp"] += 1

    def snapshot(self, phase, idle=False):
        result = self.sample(phase, idle)
        assert self.index == socket.if_nametoindex(tun.IFACE)
        self.record("interface", phase=phase, **link_counters(self.index))
        return result

    def activity(self):
        with contextlib.ExitStack() as stack:
            tcp, udp = [], []
            checks = [sha256() for _ in range(4)]
            expected = sha256()
            for _ in range(2):
                tcp.extend(self.open_flow(stack) for _ in range(5))
                self.change()
            for level in (40, 80, 106):
                while len(tcp) < level:
                    tcp.append(self.open_flow(stack))
                if level == 106:
                    for i in range(34):
                        u = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                        u.settimeout(4)
                        self.datagram(u, "A", i)
                        udp.append(u)
                state = self.snapshot(f"tcp-{level}")
                assert state["tcp"] == level and state["udp"] == len(udp)
                assert state["oldFlows"] == 10 and state["metrics"]["oldGenerations"] == 2
            # About 22 Mbit/s of verified payload per direction. Four TCP
            # connections transmit in turn. No catch-up retries on any error.
            start = time.monotonic()
            seconds = 2 if self.args.pilot else 12
            for tick in range(seconds):
                self.cycle = tick+1
                for j in range(21):
                    self.heartbeat_short(tcp, checks, expected)
                    due = start+tick+(j+1)/21
                    time.sleep(max(0, due-time.monotonic()))
                for i, u in enumerate(udp):
                    self.datagram(u, "A", 34*(tick+1)+i)
                for i, conn in enumerate(tcp):
                    token = bytes([tick, i])
                    conn.sendall(token)
                    assert exact(conn, 2) == token
                for i in range(12):
                    assert home.dns.lookup(self.stub, f"t{tick}-{i}.query.test", tcp=i == 0) == "192.0.2.7"
                    self.totals["dns"] += 1
                self.snapshot("burst")
            self.record("bulk", seconds=time.monotonic()-start, total=self.totals["usefulBytes"],
                        digests=[h.hexdigest() for h in checks], expected=expected.hexdigest())
            assert all(x.digest() == expected.digest() for x in checks)
            self.lists(1)
            self.change()
            self.check_paths()
            for i, u in enumerate(udp):
                self.datagram(u, "A", 65536+i)
            u = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            u.settimeout(4)
            self.datagram(u, "B", 99999)
            for i, conn in enumerate(tcp):
                token = b"held" + bytes([i])
                conn.sendall(token)
                assert exact(conn, len(token)) == token
            held = self.snapshot("cutover")
            assert held["oldFlows"] == 140 and held["udp"] == 35
        end = time.monotonic()
        for seconds in ([1, 3, 8, 11] if self.args.pilot else [1, 5, 15, 30, 55, 65, 75, 90]):
            time.sleep(max(0, end+seconds-time.monotonic()))
            self.snapshot(f"cool-{seconds}", idle=seconds >= (8 if self.args.pilot else 65))

    def heartbeat_short(self, tcp, checks, expected):
        for i in range(4):
            tcp[i].sendall(home.CHUNK)
            buf = exact(tcp[i], len(home.CHUNK))
            assert buf == home.CHUNK
            checks[i].update(buf)
            self.totals["usefulBytes"] += len(buf)
        expected.update(home.CHUNK)

    def run(self, stack):
        target = self.args.binary
        code = target.read_bytes()
        self.sha = home.sha(code)
        assert self.sha == (target.parent/"SHA256SUMS").read_text().split()[0]
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        path = work/"core"
        path.write_bytes(code)
        path.chmod(0o700)
        del code
        self.runner = Runner(path, work)
        self.peers = {x: self.listen(stack, x, (LO, 0)) for x in "AB"}
        for address in (home.CONTROL, home.BLOCK):
            self.listen(stack, "D", address)
        provider = stack.enter_context(socketserver.UDPServer((LO, 0), UDPDNS))
        threading.Thread(target=provider.serve_forever, args=(.1,), daemon=True).start()
        stack.callback(provider.shutdown)
        self.provider = provider.server_address[1]
        self.proxy, self.stub = (LO, port()), (LO, port())
        while self.stub == self.proxy:
            self.stub = (LO, port())
        self.lists()
        self.runner.write(self.document(0))
        before = tun.snapshot()
        cmd = self.runner.command
        self.runner.command = ["sh", "-ec", 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"', "_",
                               str(self.group), *cmd]
        try:
            self.started = self.runner.start()
            self.runner.command = cmd
            self.index = socket.if_nametoindex(tun.IFACE)
            assert tun.IFACE in tun.ip("route", "get", tun.TARGET[0])
            self.record("start", sha256=self.sha, started=self.started["started"], pid=self.runner.process.pid,
                        index=self.index, os=os.uname().release, cpus=sorted(os.sched_getaffinity(0)),
                        limit=int((self.group/"memory.max").read_text()), gomaxprocs=os.environ.get("GOMAXPROCS"),
                        harness=home.sha(Path(__file__).read_bytes()), pilot=self.args.pilot,
                        version=json.loads(subprocess.check_output([str(path), "version"])))
            self.snapshot("startup")
            self.activity()
        finally:
            self.runner.command = cmd
            self.runner.stop()
        assert self.runner.process.returncode == 0 and before == tun.snapshot()
        assert tun.IFACE not in dict(socket.if_nameindex()).values()
        self.record("exit", code=self.runner.process.returncode, routesRestored=True,
                    cgroup=home.group_stats(self.group), peak=int((self.group/"memory.peak").read_text()))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--pilot", action="store_true")
    exercise(p.parse_args(), Burst)


def exercise(args, scenario):
    if not __debug__ or Path("/proc/self/cgroup").read_text().strip() != "0::/":
        raise RuntimeError("tests need assertions and an isolated Linux host with cgroup v2")
    tun.check_isolation()
    with args.output.open("x") as out:
        base = Path(tempfile.mkdtemp(prefix="obhod-burst-", dir="/sys/fs/cgroup"))
        trial = scenario(args, base, out)
        try:
            (base/"memory.max").write_text(str(192 << 20))
            if (base/"memory.swap.max").exists():
                (base/"memory.swap.max").write_text("0")
            with contextlib.ExitStack() as stack:
                trial.run(stack)
            trial.record("result", result="PASS", totals=trial.totals)
        except BaseException:
            trial.record("result", result="FAIL", reason=traceback.format_exc(limit=6), receivers=trial.errors[:3])
            raise
        finally:
            base.rmdir()


if __name__ == "__main__":
    main()
