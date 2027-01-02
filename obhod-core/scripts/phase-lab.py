#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Diagnose collection timing without changing the benchmark used for release measurements."""
from argparse import ArgumentParser, Namespace
import contextlib
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path
import platform
import time
import traceback

from benchmark import Lab, clock

capture = importlib.import_module("retention-lab").profile


class DiagnosticLab(Lab):
    def point(self, tag, detail=True):
        obs = super().point(tag, detail)
        if tag in ("before", "large2", "small", "change40", "change60", "held", "idleEnd"):
            checkpoint = self.checkpoint = getattr(self, "checkpoint", 0)+1
            before = clock()
            capture(self.args.profiles, checkpoint)
            obs.update(checkpoint=checkpoint, captureMs=round((clock()-before)*1000, 3))
        return obs


def run(args, report):
    args.profiles = args.output/"profiles"
    args.profiles.mkdir()
    os.environ["OBHOD_TEST_PROFILE_DIR"] = str(args.profiles.resolve())
    with contextlib.ExitStack() as stack:
        lab = DiagnosticLab(stack, args.binary, "native-profile", args)
        try:
            report.update(lab.run())
            assert len(lab.audit) == 103 and len(lab.probes) == 50 and not lab.early
            assert report["updates"]["savedTransfers"] == 4 and not report["updates"]["backgroundErrors"]
            assert report["before"]["deliveryResult"] == report["after"]["deliveryResult"] == "PASS"
            child = lab.child
            lab.stop()
            assert child.returncode == 0
        finally:
            report.update(samples=lab.samples, early=lab.early, audit=lab.audit)
    series = [json.loads(s) for s in (args.profiles/"runtime.jsonl").read_text().splitlines()]
    checkpoints = {s["checkpoint"]: s for s in series if s["checkpoint"] > 0}
    assert sorted(checkpoints) == list(range(1, 8)) and series[-1]["checkpoint"] == -1
    assert (args.profiles/"cpu.pprof").stat().st_size
    for number in checkpoints:
        for name in ("heap", "goroutine", "block", "threadcreate"):
            assert (args.profiles/f"{number}-{name}.pprof").stat().st_size
    report["checkpoints"] = {s["tag"]: checkpoints[s["checkpoint"]] for s in lab.samples if "checkpoint" in s}
    report["readings"] = len(series)
    report["gcTransitions"] = [
        dict(at=s["elapsedMs"], gc=s["numGC"], goal=s["goal"], live=s["lastGCLive"],
             heap=s["heapAlloc"], total=s["totalAlloc"], sys=s["sys"]-s["heapReleased"])
        for prev, s in zip(series, series[1:]) if prev["numGC"] != s["numGC"]]
    return report


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("output", type=Path)
    options = p.parse_args()
    if not __debug__ or (os.name == "posix" and os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")):
        raise RuntimeError("enable assertions and use an isolated test network")
    fixed = dict(changes=100, samples=200, large=100000, duration=2.0, period=0.2, idle=1.0, bulk=3)
    result = dict(result="FAIL", diagnostic=True, platform=platform.platform(), startedUtc=time.time(),
                  options=fixed, sha256=sha256(options.binary.read_bytes()).hexdigest())
    options.output.mkdir(parents=True, exist_ok=False)
    try:
        run(Namespace(**vars(options), **fixed), result)
        result["result"] = "PASS"
        print("PASS", result["readings"], "runtime samples")
    except BaseException:
        result["failure"] = traceback.format_exc(limit=6)
        raise
    finally:
        (options.output/"phase.json").write_text(json.dumps(result, indent=2)+"\n")
