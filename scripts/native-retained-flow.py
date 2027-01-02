#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that long-lived TCP streams alone can retain an old rule generation."""
import argparse
import contextlib
from hashlib import sha256
import importlib
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "obhod-core/scripts"))
cohort = importlib.import_module("cohort-lab")


class Retained(cohort.Cohorts):
    def snapshot(self, phase, idle=False):
        state = super().snapshot(phase, idle)
        expected = int(phase.startswith("hold-") or phase == "penultimate")
        assert state["metrics"]["heldOutbounds"] == expected, phase
        return state

    def activity(self):
        # Synthetic levels. The idle limit of the local echo servers is 90 s.
        self.record("model", script=sha256(Path(__file__).read_bytes()).hexdigest(),
                    retained=[61, 48, 36, 22, 12, 8], final=42)
        self.point("base", 0, 0, 0, 0)
        hashes = [sha256() for _ in range(4)]
        digest = sha256()
        with contextlib.ExitStack() as stack:
            old = [self.open_flow(stack) for _ in range(61)]
            self.heartbeat_short(old, hashes, digest)
            self.point("initial", 61, 0, 0, 0)
            # Replace the local endpoint for the same ID. Leave its old echo
            # server running so the original streams can finish naturally.
            first = self.peers["A"]
            self.peers["A"] = self.listen(stack, "A", (first.server_address[0], 0))
            assert self.peers["A"].server_address != first.server_address
            self.change()
            current = []
            start = time.monotonic()
            step_seconds, steps = (.4, 12) if self.args.pilot else (10, 180)
            shrink_every = 1 if self.args.pilot else 6
            change_every = 4 if self.args.pilot else 24
            for tick in range(steps + 1):
                time.sleep(max(0., start + step_seconds * tick - time.monotonic()))
                if tick and tick % change_every == 0:
                    cohort.close_to(current, 0)
                    self.cycle += 1
                    self.lists(self.cycle % 9)
                    self.change()
                n = (61, 48, 36, 22, 12, 8)[min(5, tick // shrink_every)]
                cohort.close_to(old, n)
                # After draining an older cohort, keep a steady total of 42.
                while len(old) + len(current) < 42:
                    current.append(self.open_flow(stack))
                self.echo(old + current, tick)
                self.heartbeat_short(old, hashes, digest)
                if tick % shrink_every == 0 or tick % change_every == 0:
                    self.point(f"hold-{tick}", len(old) + len(current), 0, n, 1)
            expected = digest.hexdigest()
            result = [h.hexdigest() for h in hashes]
            assert result == [expected] * 4
            self.record("bulk", digests=result, expected=expected, elapsedSec=time.monotonic() - start)
            # Closing the last retained connection must free its generation
            # while all connections made under the current one continue.
            cohort.close_to(old, 1)
            self.point("penultimate", 35, 0, 1, 1)
            cohort.close_to(old, 0)
            self.echo(current, steps + 1)
            self.point("retired", 34, 0, 0, 0)
        time.sleep(8)
        self.point("closed", 0, 0, 0, 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pilot", action="store_true")
    parser.set_defaults(ingress="tun")
    cohort.fd.burst.exercise(parser.parse_args(), Retained)
