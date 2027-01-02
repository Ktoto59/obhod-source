#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hold TUN payload and concurrency steady while changing HTTPS connection lifetimes."""
from argparse import ArgumentParser
from contextlib import ExitStack
from hashlib import sha256
import importlib
from pathlib import Path
import socket
import time

from accept import exact

pending = importlib.import_module("pending-lab")


def tick():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


def cpu(group):
    data = dict(s.split() for s in (group/"cpu.stat").read_text().splitlines())
    return int(data["usage_usec"])


class Echo(pending.HTTPSFixture):
    def handle(self):
        # Avoid combining the CONNECT reply with the separate receiver marker.
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().handle()


class Turnover(pending.Pending):
    def listen(self, stack, label, addr):
        server = super().listen(stack, label, addr)
        if label in ("A", "B"):
            server.RequestHandlerClass = Echo
        return server

    def point(self, label):
        st = self.snapshot(label)
        assert st["tcp"] == 98 and st["udp"] == 0 and st["oldFlows"] == 8
        assert st["metrics"]["oldGenerations"] == 3

    def stage(self, stack, mode, old, current, seconds):
        self.point(mode+"-begin")
        lag, delivery, opens = [], [], []
        received = sha256()
        begin_cpu = cpu(self.group)
        begin = tick()
        for i in range(seconds*40):
            due = begin + 25_000_000*i
            time.sleep(max(0, (due-tick())/1e9))
            start = tick()
            lag.append((start-due)/1e6)
            slot = i%len(current)
            if mode == "replace":
                current[slot].close()
                current[slot] = self.open_flow(stack)
                opens.append((tick()-start)/1e6)
            # Same addresses, node choices, framing and useful bytes in both stages.
            data = i.to_bytes(4, "big") + bytes(range(256))*37 + bytes(124)
            conn = current[slot]
            conn.sendall(data)
            reply = exact(conn, len(data))
            assert reply == data
            received.update(reply)
            self.totals["usefulBytes"] += len(reply)
            delivery.append((tick()-start)/1e6)
            if i%5 == 0:
                long = old[(i//5)%len(old)]
                long.sendall(data[:4])
                assert exact(long, 4) == data[:4]
        time.sleep(max(0, (begin+seconds*1_000_000_000-tick())/1e9))
        end = tick()
        used = cpu(self.group)-begin_cpu
        self.record("delivery", mode=mode, digest=received.hexdigest(), seconds=seconds, elapsedNs=end-begin,
                    cpuUs=used, lagMs=lag, opensMs=opens, deliveryMs=delivery)
        self.snapshot(mode+"-end")
        time.sleep(.5)
        self.point(mode+"-settled")

    def activity(self):
        order = ["keep", "replace"]
        if self.args.replace_first:
            order.reverse()
        self.record("model", stages=order, script=sha256(Path(__file__).read_bytes()).hexdigest())
        with ExitStack() as stack:
            old = []
            for n in (3, 3, 2):
                old.extend(self.open_flow(stack) for _ in range(n))
                self.change()
            current = [self.open_flow(stack) for _ in range(90)]
            time.sleep(.5)
            for mode in order:
                self.stage(stack, mode, old, current, 4 if self.args.pilot else 12)
        time.sleep(1)
        self.snapshot("released", idle=True)
        time.sleep(3)
        self.snapshot("idle", idle=True)


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--pilot", action="store_true")
    p.add_argument("--replace-first", action="store_true")
    p.set_defaults(https=True, doh=False, mode="single", window="1205")
    pending.burst.exercise(p.parse_args(), Turnover)
