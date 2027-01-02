#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Equal work, smooth versus bunched data in an isolated Linux System TUN."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import importlib
from pathlib import Path
import socket
import time

from benchstats import HOST_CLOCK, host_ns

burst = importlib.import_module("burst-lab")
CHUNK = burst.home.CHUNK
STREAMS = 4


def block(number):
    return number.to_bytes(8, "big") + CHUNK[8:]


def transport():
    lines = [row.split()[1:] for row in Path("/proc/net/snmp").read_text().splitlines()
             if row.startswith("Tcp: ")]
    names, values = lines
    counts = dict(zip(names, map(int, values), strict=True))
    return {k: counts[k] for k in ("InSegs", "OutSegs", "RetransSegs", "InErrs")}


def receive(conn, stream, count, starts):
    delays = []
    digest = hashlib.sha256()
    for i in range(count):
        payload = burst.exact(conn, len(CHUNK))
        end = host_ns()
        assert payload == block(i * STREAMS + stream)
        delays.append((end - starts[i]) // 1000)
        digest.update(payload)
    return dict(bytes=count * len(CHUNK), digest=digest.hexdigest(), rttUs=delays)


def wait_until(when, clock=host_ns):
    # sleep() uses the adjusted clock on Linux. Recheck against absolute
    # deadlines so the wall rate stays fixed even when the two diverge.
    while (delay := when - clock()) > 0:
        time.sleep(delay / 1e9 * (.85 if delay > 2_000_000 else 1))


class Rate(burst.Burst):
    def snapshot(self, phase, idle=False):
        status = super().snapshot(phase, idle)
        self.record("net", phase=phase, **transport())
        return status

    def check_level(self, phase):
        state = self.snapshot(phase)
        assert state["tcp"] == self.args.tcp and state["oldFlows"] == 8 and state["udp"] == self.args.udp
        assert state["metrics"]["oldGenerations"] == 3

    def load(self, mode, tcp, udp, duration):
        rate = STREAMS * self.args.per_stream
        starts = [[] for _ in range(STREAMS)]
        with ThreadPoolExecutor(max_workers=STREAMS) as threads:
            self.check_level(mode + "-start")
            futures = [threads.submit(receive, tcp[i], i, duration * self.args.per_stream, starts[i])
                       for i in range(STREAMS)]
            adjusted = time.monotonic_ns()
            origin = host_ns()
            for sec in range(duration):
                start = origin + sec * 10**9
                slips = []
                for j in range(rate):
                    number = sec * rate + j
                    stream = number % STREAMS
                    due = start + (j * 10**9 // rate if mode == "smooth" else 0)
                    wait_until(due)
                    when = host_ns()
                    starts[stream].append(when)
                    slips.append((when - due) // 1000)
                    tcp[stream].sendall(block(number))
                # Distinct echo tokens for setup and both phases. A delayed
                # datagram from the other pattern must never count as a reply.
                first = ((self.cycle - 1) * duration + sec + 1) * len(udp)
                for i, conn in enumerate(udp):
                    self.datagram(conn, "B", first + i)
                self.record("schedule", mode=mode, second=sec+1, lateUs=slips)
                wait_until(start + 10**9)
                self.check_level(mode)
            results = [f.result() for f in futures]
            elapsed = (host_ns() - origin) / 1e9
            mono = (time.monotonic_ns() - adjusted) / 1e9
        useful = sum(r["bytes"] for r in results)
        self.totals["usefulBytes"] += useful
        self.record("bulk", mode=mode, streams=results, bytes=useful, seconds=elapsed, monoSeconds=mono)

    def activity(self):
        duration = 3 if self.args.pilot else 60
        modes = ["smooth", "pulse"]
        if self.args.pulse_first:
            modes.reverse()
        self.record("model", modes=modes, duration=duration, block=len(CHUNK),
                    perStream=self.args.per_stream, tcp=self.args.tcp, udp=self.args.udp,
                    rateClock=HOST_CLOCK, cooldownClock="CLOCK_MONOTONIC",
                    script=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
        with contextlib.ExitStack() as stack:
            tcp = []
            for n in (3, 3, 2):
                tcp.extend(self.open_flow(stack) for _ in range(n))
                self.change()
            tcp.extend(self.open_flow(stack) for _ in range(self.args.tcp-len(tcp)))
            udp = []
            for i in range(self.args.udp):
                conn = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                conn.settimeout(4)
                self.datagram(conn, "B", i)
                udp.append(conn)
            time.sleep(.25)
            for i, mode in enumerate(modes):
                self.cycle = i+1
                self.load(mode, tcp, udp, duration)
                for j, conn in enumerate(tcp):
                    token = bytes([i, j]) + b"still-open"
                    conn.sendall(token)
                    assert burst.exact(conn, len(token)) == token
                time.sleep(.25)
            self.check_level("held")
        end = time.monotonic_ns()
        for k in ([1, 8] if self.args.pilot else [1, 15, 35, 55, 65]):
            wait_until(end + k * 10**9, time.monotonic_ns)
            state = self.snapshot("cool-" + str(k), idle=k >= (8 if self.args.pilot else 65))
            assert not state["tcp"] and not state["oldFlows"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--per-stream", type=int, choices=(4, 14, 21, 28, 40, 53, 61), default=14, help="32 KiB chunks per second")
    parser.add_argument("--tcp", type=int, choices=(53, 78, 79, 96, 99, 109), default=53)
    parser.add_argument("--udp", type=int, choices=(2, 3, 27, 52), default=2)
    parser.add_argument("--pulse-first", action="store_true")
    burst.exercise(parser.parse_args(), Rate)
