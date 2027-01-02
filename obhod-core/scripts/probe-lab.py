#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Observe the startup check and one or two five-minute periods on loopback."""
import argparse
import contextlib
import hashlib
import json
import pathlib
import platform
import time
from benchmark import Lab, clock, TOUCH


def observe(lab, failure, waves=2):
    events = sorted(lab.identities)
    raw = [round(t-events[0][0], 4) for t, _ in events]
    labels = [node for _, node in events]
    ok = (not failure and len(raw) == 50*waves and raw[49] <= 8
          and all(300*i-6 < raw[50*i] < 300*i+10 and raw[50*i+49]-raw[50*i] < 8
                  and sorted(labels[50*i:50*(i+1)]) == sorted(lab.nodes) for i in range(waves)))
    if lab.native and ok:
        last = lab.samples[-1]
        ok = last["go"]["probeTimers"] == 1 and last["generation"] == 21
    sha = hashlib.sha256(pathlib.Path(lab.binary).read_bytes()).hexdigest()
    return dict(result="PASS" if ok else "FAIL", binary=sha, timesSec=raw,
                labels=labels, points=lab.samples, failure=failure, early=lab.early)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--binary", action="append", required=True, help="native-full=/path or legacy-name=/path")
    p.add_argument("--output", type=pathlib.Path, required=True)
    p.add_argument("--idle", type=float, default=1)
    p.add_argument("--waves", type=int, choices=[2, 3], default=2, help="including the initial check")
    args = p.parse_args()
    with contextlib.ExitStack() as stack:
        labs = [Lab(stack, fn, name, args, identify=True) for name, fn in (s.split("=", 1) for s in args.binary)]
        failed = {}

        def record(lab, phase, exc):
            # Isolate one failed baseline without dumping its configuration.
            failed[lab.name] = dict(phase=phase, error=type(exc).__name__)
            print(lab.name, failed[lab.name], flush=True)
            lab.stop()

        for lab in labs:
            try:
                lab.boot()
                print(lab.name, "ready", len(lab.probes), flush=True)
            except Exception as exc:
                record(lab, "boot", exc)
            if lab.native and lab.name not in failed:
                try:
                    for i in range(20):
                        lab.change("B" if i % 2 == 0 else "A")
                except Exception as exc:
                    record(lab, "apply", exc)
        deadline = clock()+300*(args.waves-1)+20
        touch = clock()+45
        checkpoint = clock()+310
        while clock() < deadline:
            if clock() >= touch:
                for lab in labs:
                    if lab.name not in failed:
                        try:
                            lab.request(dest=TOUCH)
                        except Exception as exc:
                            record(lab, "touch", exc)
                touch += 45
            if args.waves == 3 and checkpoint is not None and clock() >= checkpoint:
                checkpoint = None
                for lab in labs:
                    if lab.name not in failed:
                        try:
                            lab.point("second")
                            print(lab.name, "second", len(lab.probes), flush=True)
                        except Exception as exc:
                            record(lab, "second", exc)
            if all(lab.name in failed or len(lab.probes) >= 50*args.waves for lab in labs):
                time.sleep(2)
                break
            time.sleep(0.25)
        data = {}
        phase = "third" if args.waves == 3 else "second"
        for lab in labs:
            if lab.name not in failed:
                try:
                    lab.point(phase)
                except Exception as exc:
                    record(lab, phase, exc)
            data[lab.name] = result = observe(lab, failed.get(lab.name), args.waves)
            raw = result["timesSec"]
            print(lab.name, result["result"], len(raw), raw[50:51], flush=True)
        args.output.write_text(json.dumps(dict(platform=platform.platform(), nodes=50, interval="5m",
                                                waves=args.waves, runs=data),
                               indent=2), encoding="utf8")
        if any(s["result"] != "PASS" for s in data.values()):
            raise SystemExit(1)
