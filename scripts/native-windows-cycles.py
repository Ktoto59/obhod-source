#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Supplement frozen Windows A/B trials with process cycles at existing CPU samples."""
from argparse import ArgumentParser, Namespace
from contextlib import contextmanager
import ctypes
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import runpy
from statistics import median
import sys
import time

VERIFY = runpy.run_path(str(Path(__file__).with_name("native-verify-kit.py")))
SOURCE = {
    "benchmark.py": "054167d7b38f32c47fcc23dc0234bd851edf08f603ec0a2a3954ebe5e638874d",
    "benchstats.py": "ec8bed442bacede9cfa8675fa96cd7b748b944068b864751b011a62386feb0a2",
    "accept.py": "868cc76654382d8891174f8fe00e2ee01c74a20d2c139d71a4ff72ec347553bf",
    "dns-lab.py": "741730bb51efb52c48691ed2ab3669244d958fe9fdc52c758783c1c33b4c5b43",
}
OPERATIONS = ("http", "dns", "udp", "bulk")
POINTS = (["idle", "before", "large", "large2", "small", "preChanges"]
          + [f"change{i}" for i in range(10, 101, 10)] + ["held", "drained", "after", "idleEnd"])
GO = ("gc", "totalAlloc", "mallocs", "pauseNs")


def labels():
    for point in POINTS:
        if point in ("before", "after"):
            for operation in OPERATIONS:
                yield f"{point}.{operation}.start"
                yield f"{point}.{operation}.end"
        yield point
    yield "stop"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def save(path, data):
    with path.open("x", encoding="utf8") as out:
        json.dump(data, out, indent=2, allow_nan=False)


@contextmanager
def capture(bench, rows):
    original = bench.sample
    query = ctypes.WinDLL("kernel32", use_last_error=True).QueryProcessCycleTime
    query.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64))
    query.restype = ctypes.c_int

    def observed(child):
        begin = time.perf_counter_ns()
        cycles = ctypes.c_uint64()
        if not query(int(child._handle), ctypes.byref(cycles)):
            raise ctypes.WinError(ctypes.get_last_error())
        end = time.perf_counter_ns()
        sample = original(child)
        rows.append(dict(pid=child.pid, cycles=cycles.value, cpu=sample["cpu"],
                         qpc=end, queryNs=end-begin))
        return sample

    bench.sample = observed
    try:
        yield
    finally:
        bench.sample = original


def summarize(data, rows):
    need(len(rows) == len(list(labels())) == 37, "sample count")
    need([r["tag"] for r in data["samples"]] == POINTS, "phase count")
    pid = data["samples"][0]["pid"]
    need(len(data["probeTimesMs"]) == 50 and data["updates"]["changes"] == 100 and
         data["updates"]["savedTransfers"] == 4 and not data["updates"]["backgroundErrors"], "work")
    for r in rows:
        need(r["pid"] == pid and type(r["cycles"]) is int and r["cycles"] > 0 and
             type(r["cpu"]) in (float, int) and r["cpu"] >= 0 and math.isfinite(r["cpu"]) and
             type(r["qpc"]) is int and r["qpc"] > 0 and
             type(r["queryNs"]) is int and r["queryNs"] >= 0, r)
    for a, b in zip(rows, rows[1:]):
        need(a["qpc"] <= b["qpc"]-b["queryNs"] and a["cycles"] <= b["cycles"] and
             a["cpu"] <= b["cpu"], "counter order")
    counters = dict(zip(labels(), rows))
    values = {"cpuMs": counters["idleEnd"]["cpu"]*1000,
              "cycles": counters["idleEnd"]["cycles"], "queryNs": sum(t["queryNs"] for t in rows),
              "maxQueryNs": max(t["queryNs"] for t in rows),
              "background": len(data["updates"]["background"])}
    go = {}
    for r in data["samples"]:
        point = r["tag"]
        need(r["pid"] == pid and r["cpu"] == counters[point]["cpu"], point)
        go[point] = r["go"]

    def diff(name, start, end):
        values[name+".cpuMs"] = (counters[end]["cpu"] - counters[start]["cpu"]) * 1000
        values[name+".cycles"] = counters[end]["cycles"] - counters[start]["cycles"]
        if start in go and end in go:
            for k in GO:
                values[name+"."+k] = go[end][k] - go[start][k]
                need(values[name+"."+k] >= 0, (name, k))

    for tag in ("before", "after"):
        VERIFY["check_trial_delivery"](data[tag], tag)
        for op in OPERATIONS:
            key = tag+"."+op
            diff(key, key+".start", key+".end")
            need(values[key+".cpuMs"] == data[tag][op]["cpuSeconds"]*1000, key)
    phases = {"initial": ("idle", "before"), "lists": ("before", "preChanges"),
              "paced": ("preChanges", "change80"), "burst": ("change80", "held"),
              "changes": ("preChanges", "held"), "release": ("held", "drained"),
              "repeat": ("drained", "after"), "rest": ("after", "idleEnd")}
    for phase, edges in phases.items():
        diff(phase, *edges)
    need(values["changes.cpuMs"] == data["updates"]["cpuSeconds"]*1000, "churn")
    need(counters["idle"]["cycles"] + sum(values[k+".cycles"] for k in phases if k != "changes")
         == values["cycles"], "cycle accounting")
    return values


def key_for(profile):
    return profile + "/windows-amd64"


def measure(args):
    need(os.name == "nt" and os.environ.get("GOMAXPROCS") == "16", "Windows with 16 processors")
    need({k: digest(args.source/k) for k in SOURCE} == SOURCE, "benchmark sources")
    sys.path.insert(0, str(args.source.resolve()))
    import benchmark
    key = key_for(args.profile)
    binary = {"A": args.reference, "B": args.candidate}
    need(digest(binary["A"]) == VERIFY["REFERENCE"][key] and digest(binary["B"]) == VERIFY["CORES"][key],
         "binary")
    (args.out/"details").mkdir(parents=True, exist_ok=False)
    opts = Namespace(repeat=1 if args.pilot else 7, start=0, samples=200, changes=100,
                     large=100000, duration=2.0, period=.2, idle=1.0, bulk=3, output=args.out)
    for i in range(opts.repeat):
        for side in ("AB" if bool(i % 2) != args.reverse else "BA"):
            path = args.out/f"native-{side}-{i}.json"
            need(not path.exists(), "existing trial")
            rows = []
            diag = dict(result="FAIL", key=key, pilot=args.pilot, reverse=args.reverse,
                        harness=digest(Path(__file__)), sources=SOURCE, rows=rows)
            try:
                with capture(benchmark, rows):
                    ok = benchmark.run_one(opts, "native-"+side, binary[side], i)
                diag["raw"] = digest(path)
                need(ok, path)
                if not args.pilot:
                    VERIFY["check_trial"](path, key, side, i)
                diag["values"] = summarize(VERIFY["read"](path), rows)
                diag["result"] = "PASS"
            finally:
                save(args.out/"details"/path.name, diag)


def compare(args):
    records, start, key = [], "", key_for(args.profile)
    for reverse, base in enumerate((args.first, args.second)):
        expected = set()
        for i in range(7):
            for side in ("AB" if bool(i % 2) != bool(reverse) else "BA"):
                path = base/f"native-{side}-{i}.json"
                expected.add(path.name)
                VERIFY["check_trial"](path, key, side, i)
                diag = VERIFY["read"](base/"details"/path.name)
                data = VERIFY["read"](path)
                need(diag["result"] == "PASS" and diag["key"] == key and diag["pilot"] is False and
                     diag["reverse"] is bool(reverse) and diag["raw"] == digest(path) and
                     diag["sources"] == SOURCE and diag["harness"] == digest(Path(__file__)), path)
                need(start < data["startedUtc"] and diag["values"] == summarize(data, diag["rows"]), path)
                start = data["startedUtc"]
                records.append(dict(raw=diag["raw"], side=side, trial=i, block=reverse, started=start,
                                    values=diag["values"], details=digest(base/"details"/path.name)))
        for directory in (base, base/"details"):
            need({p.name for p in directory.glob("native-*.json")} == expected, directory)
    need(len({r["raw"] for r in records}) == 28, "duplicate")
    values = {}
    for k in records[0]["values"]:
        groups = []
        for block in (0, 1, None):
            a, b = [[r["values"][k] for r in records if r["trial"] and r["side"] == side
                     and (block is None or r["block"] == block)] for side in "AB"]
            groups.append(dict(A=[median(a), min(a), max(a)], B=[median(b), min(b), max(b)],
                               higher=sum(y > x for x, y in zip(a, b)), lower=sum(y < x for x, y in zip(a, b)),
                               pct=100*(median(b)/median(a)-1) if median(a) else None))
        values[k] = groups
    save(args.out, dict(key=key, pairs=12, values=values, records=records))


if __name__ == "__main__":
    need(__debug__, "enable assertions")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=["full", "router"])
    parser.add_argument("out", type=Path)
    commands = parser.add_subparsers(required=True)
    run = commands.add_parser("measure")
    run.add_argument("source", type=Path)
    run.add_argument("reference", type=Path)
    run.add_argument("candidate", type=Path)
    run.add_argument("--pilot", action="store_true")
    run.add_argument("--reverse", action="store_true")
    run.set_defaults(action=measure)
    check = commands.add_parser("compare")
    check.add_argument("first", type=Path)
    check.add_argument("second", type=Path)
    check.set_defaults(action=compare)
    options = parser.parse_args()
    options.action(options)
