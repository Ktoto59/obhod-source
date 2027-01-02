#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Windows x64 child accounting during benchmark.Lab, excluded from timing.

The process counters, virtual address map, handles and Go snapshot overlap.
Keep them separate. A legacy run has one lifetime per restart. PID reuse is OK.
"""
import argparse
import contextlib
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

import benchmark
import benchstats
from childstats import child_details


if os.name == "nt":
    class ExtendedCounters(benchstats.Counters):
        # PROCESS_MEMORY_COUNTERS_EX2 on an up-to-date Windows 10/11 x64.
        _fields_ = [("privateWorking", c.c_size_t), ("sharedCommit", c.c_uint64)]


def counters(child):
    assert isinstance(child, subprocess.Popen) and child.poll() is None
    info = ExtendedCounters()
    assert c.sizeof(info) == 96
    info.cb = c.sizeof(info)
    if not benchstats.processInfo(c.c_void_p(int(child._handle)), c.byref(info), info.cb):
        raise c.WinError(c.get_last_error())
    if not info.privateWorking:
        raise RuntimeError("PROCESS_MEMORY_COUNTERS_EX2 private working set unavailable")
    return dict(workingSet=info.working, peakWorkingSet=info.peak, privateUsage=info.private,
                privateWorkingSet=info.privateWorking, sharedCommitUsage=info.sharedCommit,
                pagefileUsage=info.committed, peakPagefileUsage=info.commitMax,
                pagedPool=info.paged, nonPagedPool=info.nonpaged, pageFaults=info.pagefaults)


def calibrate():
    # Touch every page in a fresh child. Compare deltas, never inspect its contents.
    program = ("print('base', flush=True); input(); data = bytearray(b'x') * (24 << 20); "
               "print('touched', flush=True); input()")
    with subprocess.Popen([sys.executable, "-I", "-S", "-c", program],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        readings = {}
        try:
            for step in ("base", "touched"):
                assert child.stdout.readline().strip() == step
                readings[step] = counters(child)
                print("", file=child.stdin, flush=True)
            assert child.wait(timeout=10) == 0
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    for key in ("privateUsage", "privateWorkingSet", "peakPagefileUsage"):
        assert readings["touched"][key] - readings["base"][key] >= (20 << 20), readings
    return readings


class MemoryLab(benchmark.Lab):
    def __init__(self, *args):
        self.lifetimes = []
        super().__init__(*args)

    def point(self, tag, detail=True):
        row = super().point(tag, detail)
        start = time.perf_counter_ns()
        row["lifetime"] = len(self.lifetimes)
        row["win"] = counters(self.child)
        row.update(child_details(self.child))
        row["extraNs"] = time.perf_counter_ns() - start
        return row

    def stop(self):
        child = self.child
        if child is None:
            return
        end = dict(pid=child.pid, lifetime=len(self.lifetimes))
        self.lifetimes.append(end)
        try:
            start = time.perf_counter_ns()
            end["beforeStop"] = counters(child)
            end["extraNs"] = time.perf_counter_ns() - start
        finally:
            super().stop()
            end["exit"] = child.poll()


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def measure(label, path, trial, pos, options):
    report = dict(variant=label, trial=trial, position=pos, options=options, sha256=digest(path),
                  started=utc(), result="FAIL")
    lab = None
    try:
        with contextlib.ExitStack() as stack:
            name = "legacy" if label == "legacy" else f"native-{label}"
            lab = MemoryLab(stack, path, name, SimpleNamespace(**options))
            report.update(lab.run())
        assert not lab.early and lab.audit
        assert all(report[tag]["deliveryResult"] == "PASS" for tag in ("before", "after"))
        updates = report["updates"]
        assert updates["changes"] == options["changes"] and len(updates["transfers"]) == 4
        assert len(lab.lifetimes) == (1 if lab.native else 4 + options["changes"])
        assert all(row["exit"] is not None for row in lab.lifetimes)
        if lab.native:
            assert lab.lifetimes[0]["exit"] == 0
            assert updates["savedTransfers"] == 4 and updates["backgroundErrors"] == 0
        for number, end in enumerate(lab.lifetimes):
            assert number == end["lifetime"]
            assert end["beforeStop"]["peakWorkingSet"] >= end["beforeStop"]["workingSet"] > 0
            assert end["beforeStop"]["peakPagefileUsage"] >= end["beforeStop"]["pagefileUsage"] > 0
        assert report["samples"][-1]["tag"] == "idleEnd" and "go" in report["samples"][-1]
        for row in report["samples"]:
            end = lab.lifetimes[row["lifetime"]]
            assert row["pid"] == end["pid"]
            assert 0 < row["win"]["peakPagefileUsage"] <= end["beforeStop"]["peakPagefileUsage"]
            assert row["addressSpace"]["commit"]["private"] > 0 and row["handleTypes"]
        report["result"] = "PASS"
    except Exception:
        report["error"] = traceback.format_exc()
    if lab is not None:
        report.update(lifetimes=lab.lifetimes, samples=lab.samples, early=lab.early, audit=lab.audit)
    report["finished"] = utc()
    return report


def extract(report):
    samples = report["samples"]
    last = samples[-1]
    ends = [r["beforeStop"] for r in report["lifetimes"]]
    result = dict(maxPeakWorkingSet=max(r["peakWorkingSet"] for r in ends),
                  maxPeakPagefileUsage=max(r["peakPagefileUsage"] for r in ends),
                  maxSamplePrivateUsage=max(r["privateUsage"] for r in ends + [s["win"] for s in samples]),
                  maxPointPrivateBytes=max(s["privateBytes"] for s in samples),
                  maxPointPrivateWorkingSet=max(s["win"]["privateWorkingSet"] for s in samples),
                  maxPointSharedCommit=max(s["win"]["sharedCommitUsage"] for s in samples),
                  endPrivateWorkingSet=last["win"]["privateWorkingSet"],
                  maxPointHeap=max(s["go"]["heap"] for s in samples if "go" in s),
                  maxPointHandles=max(s["handles"] for s in samples),
                  maxPointPrivateCommit=max(s["addressSpace"]["commit"]["private"] for s in samples),
                  maxPointPrivateReserve=max(s["addressSpace"]["reserve"].get("private", 0) for s in samples),
                  endHandles=last["handles"], endPrivateBytes=last["privateBytes"],
                  endHeap=last["go"]["heap"], endWorkingSet=last["workingSet"],
                  pointCostNs=statistics.median(s["extraNs"] for s in samples),
                  stopCostNs=statistics.median(r["extraNs"] for r in report["lifetimes"]),
                  saved=report["updates"]["savedTransfers"],
                  missedWaves=len(report["incompleteChecks"]))
    return result


def run(args):
    out = args.out
    out.mkdir(parents=True, exist_ok=False)
    labels = {"A": args.a, "B": args.b, "legacy": args.legacy}
    options = dict(samples=200, changes=100, large=100000, duration=2.0, period=0.2, idle=1.0, bulk=3)
    if args.pilot:
        options.update(samples=20, changes=10, duration=0.5, bulk=1)
    # Discard one warm-up triple. Each engine then occupies each position twice.
    order = [("B", "A", "legacy")]
    if not args.pilot:
        for triple in (("A", "B", "legacy"), ("B", "legacy", "A"), ("legacy", "A", "B")):
            order.extend((triple, triple[::-1]))
    files = ("windows-memory.py", "benchmark.py", "benchstats.py", "accept.py", "dns-lab.py", "childstats.py")
    header = dict(calibration=calibrate(), platform=platform.platform(), python=platform.python_version(), options=options,
                  cpuCount=os.cpu_count(), gomaxprocs=os.getenv("GOMAXPROCS"), pilot=args.pilot, order=order,
                  scripts={file: digest(Path(__file__).with_name(file)) for file in files},
                  binaries={k: dict(sha256=digest(path), version=subprocess.check_output(
                      [str(path.resolve()), "version"], timeout=10).decode(errors="replace"))
                            for k, path in labels.items()})
    (out / "index.json").write_text(json.dumps(header, indent=2), encoding="utf8")
    data = {label: [] for label in labels}
    for n, triple in enumerate(order):
        for pos, label in enumerate(triple):
            report = measure(label, labels[label], n, pos, options)
            path = out / f"{label}-{n}.json"
            path.write_text(json.dumps(report, indent=2), encoding="utf8")
            print(report["result"], path, report.get("error", ""), flush=True)
            assert report["result"] == "PASS" and header["binaries"][label]["sha256"] == report["sha256"]
            if n or args.pilot:
                data[label].append(extract(report))
    summary = {}
    for label, rows in data.items():
        summary[label] = {}
        for field in rows[0]:
            vals = [r[field] for r in rows]
            summary[label][field] = dict(median=statistics.median(vals), min=min(vals), max=max(vals), values=vals)
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("a", "b", "legacy", "out"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--pilot", action="store_true")
    if os.name != "nt" or c.sizeof(c.c_void_p) != 8 or not __debug__:
        parser.error("requires Windows x64 with EX2 and enabled assertions")
    run(parser.parse_args())
