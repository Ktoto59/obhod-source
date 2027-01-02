#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Vary held TCP sockets and connection creations separately on the isolated System TUN."""
from argparse import ArgumentParser
from contextlib import ExitStack
from hashlib import sha256
import importlib
import os
from pathlib import Path
import socket
import time

turn = importlib.import_module("turnover-lab")
retention = importlib.import_module("retention-lab")
pending = turn.pending
LEVELS = (44, 80, 140)


def cpu_stats(group):
    values = dict(s.split() for s in (group/"cpu.stat").read_text().splitlines())
    return {k: int(values[k]) for k in ("usage_usec", "user_usec", "system_usec")}


class LocalSocks(pending.home.Receiver):
    def handle(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().handle()


class Cost(turn.Turnover):
    def listen(self, stack, label, addr):
        server = super().listen(stack, label, addr)
        if label in ("A", "B") and not self.args.https:
            server.RequestHandlerClass = LocalSocks
        return server

    def point(self, label):
        st = self.snapshot(label)
        assert st["tcp"] == self.args.connections and st["udp"] == 0 and st["oldFlows"] == 8
        assert st["metrics"]["oldGenerations"] == 3

    def usage(self, mode, operation):
        assert (self.group/"cgroup.procs").read_text().split() == [str(self.runner.process.pid)]
        before = cpu_stats(self.group)
        start = turn.tick()
        operation()
        duration = turn.tick()-start
        after = cpu_stats(self.group)
        self.record("usage", mode=mode, elapsedNs=duration, before=before, after=after)

    def checkpoint(self, number):
        if self.args.profile:
            retention.profile(self.args.profile, number)

    def activity(self):
        args = self.args
        modes = [args.only] if args.only else ["keep", "replace"]
        if args.replace_first:
            modes.reverse()
        seconds = 4 if args.pilot else (36 if args.profile else 12)
        self.record("model", stages=modes, connections=args.connections,
                    transport="https" if args.https else "socks5", seconds=seconds,
                    diagnostic=bool(args.profile), script=sha256(Path(__file__).read_bytes()).hexdigest(),
                    stage=sha256(Path(turn.__file__).read_bytes()).hexdigest())
        with ExitStack() as stack:
            old = []
            for n in (3, 3, 2):
                old.extend(self.open_flow(stack) for _ in range(n))
                self.change()
            current = [self.open_flow(stack) for _ in range(args.connections-len(old))]
            time.sleep(.5)
            self.point("ready")
            self.usage("hold", lambda: time.sleep(2))
            self.point("held")
            self.checkpoint(1)
            for mode in modes:
                # The delivery record from Turnover excludes snapshots. CPU in
                # usage includes them, for checking the user/system split only.
                self.usage(mode, lambda: self.stage(stack, mode, old, current, seconds))
            self.checkpoint(2)
        time.sleep(1)
        self.snapshot("released", idle=True)
        time.sleep(3)
        self.snapshot("idle", idle=True)
        self.checkpoint(3)
        assert not self.errors


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--pilot", action="store_true")
    p.add_argument("--connections", type=int, choices=LEVELS, required=True)
    p.add_argument("--transport", choices=("https", "socks5"), default="https")
    p.add_argument("--replace-first", action="store_true")
    p.add_argument("--only", choices=("keep", "replace"))
    p.add_argument("--profile", type=Path, help="empty output for the native_runtime_lab test executable")
    p.set_defaults(doh=False, mode="single", window="1205")
    args = p.parse_args()
    if bool(args.profile) != bool(args.only) or (args.only and args.replace_first):
        p.error("single stages are for profiling only")
    args.https = args.transport == "https"
    if os.getenv("OBHOD_TEST_PROFILE_DIR") or os.getenv("GODEBUG"):
        p.error("unexpected inherited diagnostics")
    if args.profile:
        args.profile.mkdir()
        os.environ["OBHOD_TEST_PROFILE_DIR"] = str(args.profile.resolve())
    pending.burst.exercise(args, Cost)


if __name__ == "__main__":
    main()
