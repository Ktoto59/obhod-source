#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare two fixed-work and fixed-time sessions of the delivered binaries."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import runpy
from statistics import median
import sys

VERIFY = runpy.run_path(str(Path(__file__).with_name("native-verify-kit.py")))
LAB = Path(__file__).resolve().parents[1] / "obhod-core" / "scripts"
sys.path.insert(0, str(LAB))
try:
    summarize = runpy.run_path(str(LAB / "bulk-report.py"))["summarize"]
finally:
    sys.path.pop(0)
LITE_WINDOWS = "0a50f760a5a1b744864a693c4ddfdfa81ea7340d64c2e6ab05ba8b2ed10b4c6e"
THROUGHPUT = {"mibSec", "windowMibSec"}
COST = {"peak", "private", "cgroupPeak", "cpuMsGiB", "cpuCyclesGiB"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_source(data, key, source):
    os_name = key.split("/")[1].split("-")[0]
    windows = os_name == "windows"
    role = data["label"]
    expected = {"A": VERIFY["REFERENCE"][key], "B": VERIFY["CORES"][key],
                "direct": VERIFY["CORES"][key],
                "legacy": LITE_WINDOWS if windows else VERIFY["LEGACY_LITE"]["amd64"]}
    require(expected[role] == data["sha256"], source)
    require(data["platform"].startswith("Windows" if windows else "Linux"), source)
    require(data["list"] == dict(count=100, bytes=2172, sha256=VERIFY["BENCH_LISTS"]["small"]), source)
    if role != "legacy":
        version = VERIFY["decode"](data["version"])
        require(version["os"] == os_name and version["arch"] == "amd64" and
                version["go"] == "go1.26.10", source)
        if role != "A":
            require(version["build"] == VERIFY["BUILD"], source)

    counters = data["counters"]
    require(all(type(n) is int and n >= 0 for n in counters.values()), source)
    require(data["cpu"] == data["after"]["cpu"] - data["before"]["cpu"] >= 0, source)
    if windows:
        require(set(counters) == {"cpuCycles", "readOps", "writeOps", "otherOps"} and
                data["cpuPrecise"] == data["cpu"] and data["after"]["privateBytes"] > 0, source)
    else:
        require(set(counters) == {"cpuUs", "userUs", "systemUs", "readCalls", "writeCalls"} and
                data["cpuPrecise"] == counters["cpuUs"] / 1e6 and data["cgroupPeak"] > 0, source)
        for name in ("oom", "oom_kill", "oom_group_kill"):
            require(data["memoryEvents"][name] == 0, source)

    window = data["window"]
    require(window["verified"] == window["completed"] + int(window["finishMs"] > 0), source)
    for item in (data["startedUtc"], data["startHostMs"], data["startMs"], data["after"]["peak"],
                 *data["timings"]):
        require(type(item) in (int, float) and isfinite(item) and item > 0, source)
    require(data["controllerCpu"] >= 0 and isfinite(data["controllerCpu"]), source)


def block(root, key, reverse, *, pilot=False):
    controls = key.startswith("full/")
    knobs = dict(count=3, trials=1, seconds=.3) if pilot else {}
    report = summarize(root, controls=controls, reverse=reverse, **knobs)
    if not pilot:
        original = VERIFY["read"](root / "report.json")
        require(original == json.loads(json.dumps(report, allow_nan=False)), root)
    trials = []
    for receipt in report["trials"]:
        path = root / receipt["name"]
        raw = path.read_bytes()
        require(sha256(raw).hexdigest() == receipt["raw"], path)
        data = VERIFY["decode"](raw)
        check_source(data, key, path)
        require(all(isfinite(v) and v >= 0 for v in receipt["values"].values()), path)
        trials.append(dict(label=data["label"], index=data["trial"], **receipt))
    return dict(n=report["n"], reverse=reverse, count=report["count"], seconds=report["seconds"],
                fixed=report["fixed"], hashes=report["sha256"], flags=report["flags"], trials=trials)


def span(a):
    return dict(median=median(a), low=min(a), high=max(a))


def metrics(trials):
    items = [r for r in trials if r["index"]]
    keys = set(items[0]["values"])
    require(all(set(x["values"]) == keys for x in items), "different metrics")
    labels = sorted({x["label"] for x in items})
    groups = {k: [x for x in items if x["label"] == k] for k in labels}
    result = {}
    for key in sorted(keys):
        values = {label: [x["values"][key] for x in records] for label, records in groups.items()}
        row = result[key] = {label: span(v) for label, v in values.items()}
        a, b = values["A"], values["B"]
        require(len(a) == len(b), "missing side")
        if median(a) > 0:
            row["pct"] = 100 * (median(b) / median(a) - 1)
        if min(a) > 0:
            row["pairedPct"] = span([100 * (y / x - 1) for x, y in zip(a, b)])
        row["counts"] = dict(higher=sum(y > x for x, y in zip(a, b)),
                             lower=sum(y < x for x, y in zip(a, b)),
                             tied=sum(x == y for x, y in zip(a, b)))
    return result


def combine(key, first, second):
    require(not first["reverse"] and second["reverse"], "order")
    for field in ("n", "count", "seconds", "hashes", "fixed"):
        require(first[field] == second[field], field)
    require(first["n"] == 6 and first["count"] == 192 and first["seconds"] == 3, "not scored")
    trials = first["trials"] + second["trials"]
    require(all(a["started"] < b["started"] for a, b in zip(trials, trials[1:])), "UTC order")
    require(len({r["raw"] for r in trials}) == len(trials), "duplicate source")
    names = set(first["hashes"])
    totals = {}
    for label in sorted(names):
        records = [r for r in trials if r["index"] and r["label"] == label]
        require([r["index"] for r in records] == list(range(1, 7)) * 2, "pair order")
        totals[label] = dict(bodies=len(records)*192, window=sum(x["completed"] for x in records),
                             includingBoundary=sum(x["verified"] for x in records))
    sides = {}
    for r in (first, second):
        summary = metrics(r["trials"])
        found = {k for k, v in summary.items()
                 if (k in THROUGHPUT and v["pct"] < -5) or (k in COST and v["pct"] > 5)}
        require(found == set(r["flags"]), "threshold mismatch")
        sides["reverse" if r["reverse"] else "original"] = summary
    flags = [sorted(row["flags"]) for row in (first, second)]
    return dict(key=key, pairs=12, totals=totals, values=metrics(trials), blocks=sides, flags=flags,
                repeated=sorted(set(flags[0]) & set(flags[1])), sources=[first, second])


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    p = ArgumentParser(description=__doc__)
    p.add_argument("key", choices=sorted(VERIFY["REFERENCE"]))
    p.add_argument("first", type=Path)
    p.add_argument("second", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    report = combine(args.key, block(args.first, args.key, False), block(args.second, args.key, True))
    encoded = json.dumps(report, indent=2, sort_keys=True, allow_nan=False)
    with args.output.open("x", encoding="utf8", newline="\n") as out:
        out.write(encoded + "\n")
    print(args.key, report["totals"], report["flags"], report["repeated"])


if __name__ == "__main__":
    main()
