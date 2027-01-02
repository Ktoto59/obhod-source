#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Release interleaved TCP generations on a private TUN with mixed UDP load."""
import argparse
import contextlib
from hashlib import sha256
import importlib
from pathlib import Path
import time

from accept import exact

fd = importlib.import_module("fd-lab")
# Rounded synthetic levels, not a time series. Only TCP spans a cutover.
# (total TCP, UDP, retained TCP). UDP is renewed in the new revision.
LEVELS = ((64, 1, 62), (60, 1, 52), (56, 1, 48), (70, 1, 44), (80, 26, 40),
          (96, 1, 38), (84, 1, 36), (96, 2, 34), (92, 1, 32))
RELEASE = ((1, 29), (3, 5), (0, 2), (2, 0))


def close_to(sockets, n):
    assert 0 <= n <= len(sockets)
    while len(sockets) > n:
        sockets.pop().close()


class Cohorts(fd.Census):
    def echo(self, flows, step):
        for i, conn in enumerate(flows):
            data = b"kept" + bytes([step, i])
            conn.sendall(data)
            assert exact(conn, len(data)) == data
        self.record("echo", step=step, kept=len(flows))

    def udp(self, sock):
        sock.settimeout(4)
        self.datagram(sock, "A", self.totals["udp"])

    def activity(self):
        self.record("model", ingress=self.args.ingress, script=sha256(Path(__file__).read_bytes()).hexdigest())
        self.point("base", 0, 0, 0, 0)
        checks = [sha256() for _ in range(4)]
        expected = sha256()
        with contextlib.ExitStack() as stack:
            old = []
            for n in (3, 3, 2):
                old.append([self.open_flow(stack) for _ in range(n)])
                self.change()
            old.append([self.open_flow(stack) for _ in range(54)])
            self.heartbeat_short(old[0] + old[1], checks, expected)
            self.point("before", 62, 0, 8, 3)
            self.change()
            current = []
            keep = self.new_udp(stack)
            for step, (total, udp, count) in enumerate(LEVELS):
                close_to(old[-1], count-8)
                while len(current) < total-count:
                    current.append(self.open_flow(stack))
                close_to(current, total-count)
                self.echo([s for group in old for s in group] + current, step)
                self.heartbeat_short(old[0] + old[1], checks, expected)
                self.udp(keep)
                for _ in range(udp-1):
                    self.udp(self.new_udp(stack))
                self.point(f"step-{step}", total, udp, count, 4)
                if udp > 1:
                    # Five-second UDP idle limit. Renew only the persistent port.
                    for _ in range(4):
                        time.sleep(2)
                        self.udp(keep)
            hashes = [h.hexdigest() for h in checks]
            assert hashes == [expected.hexdigest()] * 4
            self.record("bulk", digests=hashes, expected=expected.hexdigest())
            for n, (which, remain) in enumerate(RELEASE):
                close_to(old[which], 0)
                self.echo([s for group in old for s in group] + current, len(LEVELS)+n)
                self.udp(keep)
                self.point(f"retire-{which}", remain+len(current), 1, remain, 3-n)
        time.sleep(8)
        self.point("closed", 0, 0, 0, 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pilot", action="store_true")
    parser.set_defaults(ingress="tun")
    fd.burst.exercise(parser.parse_args(), Cohorts)
