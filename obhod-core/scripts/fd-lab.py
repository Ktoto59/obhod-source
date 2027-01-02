#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Count the descriptors of our own isolated child with SOCKS or System TUN ingress."""
import argparse
from collections import Counter
import contextlib
from hashlib import sha256
import importlib
import os
from pathlib import Path
import socket
import time

from accept import associate, endpoint, exact

burst = importlib.import_module("burst-lab")
TARGET = burst.tun.TARGET


def descriptors(child):
    """Count only. Never report a link target or a socket identifier."""
    if child.poll() is not None:
        raise RuntimeError("child exited before census")
    root = Path("/proc") / str(child.pid)
    pairs, kinds = Counter(), Counter()
    start = time.monotonic_ns()
    for fd in (root / "fd").iterdir():
        try:
            value = os.readlink(fd)
        except FileNotFoundError:
            kinds["closed"] += 1
            continue
        kind = value.partition(":")[0]
        if kind == "pipe":
            pairs[value] += 1
        kinds[kind if kind in ("pipe", "socket", "anon_inode") else "other"] += 1
    duration = time.monotonic_ns() - start
    if child.poll() is not None:
        raise RuntimeError("child exited during census")
    soft, hard = next(row.split()[3:5] for row in (root / "limits").read_text().splitlines()
                      if row.startswith("Max open files"))
    return dict(kinds=kinds, total=sum(kinds.values()), pairs=sum(n == 2 for n in pairs.values()),
                soft=soft, hard=hard, readUs=duration/1000)


class Census(burst.Burst):
    def document(self, rev):
        doc = super().document(rev)
        doc["limits"] = {"udpIdle": 5}
        return doc

    def open_flow(self, stack, address=TARGET):
        if self.args.ingress == "socks":
            return burst.home.Soak.open_flow(self, stack, address)
        return super().open_flow(stack, address)

    def new_udp(self, stack):
        if self.args.ingress == "socks":
            return associate(stack, self.proxy)
        return stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))

    def send_udp(self, conn, number):
        # All these sources were opened on B and must still reply from B.
        conn.settimeout(4)
        if self.args.ingress == "tun":
            return self.datagram(conn, "B", number)
        head = b"\0\0\0" + endpoint(TARGET)
        data = number.to_bytes(4, "big") + bytes(range(252))
        conn.send(head + data)
        assert conn.recv(1024) == head + b"B" + data
        self.totals["udp"] += 1

    def point(self, phase, tcp, udp, old, generations):
        time.sleep(.25)
        state = self.snapshot(phase, idle=not tcp)
        assert (state["tcp"], state["udp"], state["oldFlows"]) == (tcp, udp, old), phase
        assert state["metrics"]["oldGenerations"] == generations
        stats = dict(row.split() for row in (self.group/"memory.stat").read_text().splitlines())
        memory = {k: int(stats[k]) for k in ("anon", "file", "kernel", "sock", "slab", "slab_unreclaimable")
                  if k in stats}
        self.record("descriptors", phase=phase, memory=memory, **descriptors(self.runner.process))

    def activity(self):
        self.record("model", ingress=self.args.ingress, script=sha256(Path(__file__).read_bytes()).hexdigest())
        self.point("base", 0, 0, 0, 0)
        with contextlib.ExitStack() as stack:
            sockets = []
            for count in (3, 3, 2):
                sockets.extend(self.open_flow(stack) for _ in range(count))
                self.change()
            checks = [sha256() for _ in range(4)]
            expected = sha256()
            for level in (47, 75, 132):
                sockets.extend(self.open_flow(stack) for _ in range(level - len(sockets)))
                self.heartbeat_short(sockets, checks, expected)
                self.point(f"tcp-{level}", level, 0, 8, 3)
            udp = [self.new_udp(stack) for _ in range(26)]
            for index, conn in enumerate(udp):
                self.send_udp(conn, index)
            self.point("mixed", 132, 26, 8, 3)
            self.change()
            for index, conn in enumerate(udp):
                self.send_udp(conn, index + len(udp))
            for index, conn in enumerate(sockets):
                msg = bytes([index]) + b"-kept"
                conn.sendall(msg)
                assert exact(conn, len(msg)) == msg
            self.heartbeat_short(sockets, checks, expected)
            self.point("retired", 132, 26, 158, 4)
            hashes = [h.hexdigest() for h in checks]
            assert hashes == [expected.hexdigest()] * 4
            self.record("bulk", digests=hashes, expected=expected.hexdigest(), tcp=len(sockets), udp=len(udp))
        time.sleep(8)
        self.point("closed", 0, 0, 0, 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--ingress", required=True, choices=("socks", "tun"))
    parser.add_argument("--pilot", action="store_true")
    burst.exercise(parser.parse_args(), Census)
