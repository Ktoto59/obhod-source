#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate the preregistered pairs, including unscored warm-up, from raw ledgers."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
from statistics import median
from benchstats import percentiles

spec = importlib.util.spec_from_file_location("bench", Path(__file__).with_name("bench-report.py"))
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)
MIB = 1 << 20
CHECK = {"peak", "privateMax", "idleEnd.resident", "idleEnd.private", "cpu", "cpuAll", "applyp95",
         "ackp95", "changep95", "mibSec", "bulkCpu", "idleEndPss", "peakPss"}


def numbers(data, key):
    r = bench.row(data, key)
    changes, samples = data["audit"][3:], data["samples"]
    assert data["result"] == data["firstRoute"] == data["continuity"] == "PASS"
    assert len(changes) == 100 and len(data["probeTimesMs"]) == 50
    assert all(step["active"] == f"rev{i}" and step["generation"] == i
               and step["decisionMs"] >= step["ackMs"] for i, step in enumerate(data["audit"], 2))
    assert data["updates"]["ackMs"] == percentiles([s["ackMs"] for s in changes])
    for p in ("p50", "p95", "p99"):
        r["ack"+p] = data["updates"]["ackMs"][p]
    r["cpuAll"] = samples[-1]["cpuAll"]
    r["durationMs"] = data["elapsedMs"]
    if "Pss" in samples[0]:
        r["peakPss"] = max(v["Pss"] for v in samples) / MIB
        r["idleEndPss"] = samples[-1]["Pss"] / MIB
        r["hostAvailMin"] = min(v["MemAvailable"] for v in samples) / MIB
    r["exitOverheadp50"] = median(step["decisionMs"]-step["ackMs"] for step in changes)
    phases = (data["before"], data["after"])
    for kind in ("http", "dns", "udp"):
        raw = [v for d in phases for v in d[kind]["rawMs"]]
        assert len(raw) == 400
        for p in ("p50", "p95", "p99"):
            r[kind+p] = percentiles(raw)[p]
        r[kind+"Cpu"] = sum(d[kind]["cpuSeconds"] for d in phases)
    assert all(d["bulk"]["bytesEach"] == 16*MIB and len(d["bulk"]["rawMs"]) == 3 for d in phases)
    r["mibSec"] = 96000 / sum(sum(d["bulk"]["rawMs"]) for d in phases)
    r["bulkCpu"] = sum(d["bulk"]["cpuSeconds"] for d in phases)
    return r


def check(root, reverse, host_clock=False):
    trials, rows, hashes, fixed = [], {}, {}, None
    files = sorted(p for p in root.glob("native-*.json"))
    assert len(files) == 14
    for i in range(7):
        order = "AB" if (i%2) != reverse else "BA"
        for label in order:
            f = root / f"native-{label}-{i}.json"
            raw = f.read_bytes()
            data = json.loads(raw)
            assert data["trial"] == i and data["profile"] == f"native-{label}"
            assert (not trials or trials[-1]["started"] < data["startedUtc"])
            constants = {x: data[x] for x in ("platform", "harness", "cpuCount", "python", "options",
                                              "small", "small2", "large", "large2")}
            assert fixed is None or constants == fixed
            fixed = constants
            if host_clock:
                assert data["options"]["host_clock"] is True
                assert data["hostClock"] == ("QueryPerformanceCounter" if data["platform"].startswith("Windows")
                                             else "CLOCK_MONOTONIC_RAW")
                for field, filename in (("harness", "benchmark.py"), ("benchstats", "benchstats.py")):
                    assert data[field] == hashlib.sha256(Path(__file__).with_name(filename).read_bytes()).hexdigest()
            else:
                assert data["harness"] == "054167d7b38f32c47fcc23dc0234bd851edf08f603ec0a2a3954ebe5e638874d"
            assert hashes.setdefault(label, data["sha256"]) == data["sha256"]
            version = json.loads(data["version"])["version"]
            assert version == ("0.1.2-experimental" if label == "A" else "0.2.0-experimental")
            row = numbers(data, str(f))
            if host_clock:
                assert data["perfElapsedMs"] > 0 and data["elapsedMs"] > 0
                row["elapsedRatio"] = data["perfElapsedMs"] / data["elapsedMs"]
            trials.append(dict(name=f.name, started=data["startedUtc"], raw=hashlib.sha256(raw).hexdigest(), values=row))
            rows[i, label] = row
    assert hashes["A"] != hashes["B"]
    report = dict(n=6, warmup=0, result="PASS", sha256=hashes, fixed=fixed, flags=[], values={}, trials=trials)
    for name in rows[1, "A"]:
        a, b = [[rows[i, side][name] for i in range(1, 7)] for side in "AB"]
        if any(x is None for x in a+b):
            continue
        def span(v):
            return dict(median=median(v), min=min(v), max=max(v))
        item = report["values"][name] = dict(A=span(a), B=span(b), pairs=list(zip(a, b)))
        if median(a):
            item["pct"] = (median(b)/median(a)-1)*100
            if all(a):
                item["pairedPct"] = span([(y/x-1)*100 for x, y in zip(a, b)])
            if name in CHECK and item["pct"] * (-1 if name == "mibSec" else 1) > 5:
                report["flags"].append(name)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--host-clock", action="store_true")
    args = p.parse_args()
    data = check(args.root, args.reverse, args.host_clock)
    (args.root/"report.json").write_text(json.dumps(data, indent=2)+"\n")
    for name in ["start", "applyp50", "ackp50", "changep50", "dnsp95", "idleEnd.alloc", *sorted(CHECK)]:
        x = data["values"].get(name)
        if x:
            print(f'{name:18s} {x["A"]["median"]:9.4f} -> {x["B"]["median"]:9.4f} {x.get("pct", 0):+.2f}%')
    print("Investigate:", data["flags"])
