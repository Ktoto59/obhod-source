#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate a full bulk series, including warmup, and derive per-GiB metrics."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from benchmark import BULK_HASH
from benchstats import percentiles


MIB = 1 << 20


def span(values):
    return dict(median=median(values), min=min(values), max=max(values))


def summarize(root, controls=False, reverse=False, count=192, trials=6, seconds=3.0):
    rows, hashes, record = {}, {}, []
    labels = ["A", "B"] + (["legacy", "direct"] if controls else [])
    fixed = None
    for i in range(trials+1):
        order = labels.copy()
        if bool(i % 2) == reverse:
            order[:2] = reversed(order[:2])
        if i % 2 and controls:
            order[2:] = reversed(order[2:])
        for name in order:
            f = root/f"{name}-{i}.json"
            raw = f.read_bytes()
            d = json.loads(raw)
            assert d["result"] == "PASS" and d["trial"] == i and d["label"] == name, f
            assert d["count"] == count and len(d["timings"]) == count and d["failCount"] == 0
            assert d["probes"] == 50 and not d["early"] and d["bytes"] == count*16*MIB
            assert d["valueHash"] == BULK_HASH and d["cpuPrecise"] >= 0 and d["elapsed"] > 0
            assert 0 <= d["elapsed"]*1000-sum(d["timings"]) < 250
            assert abs(d["mibSec"]-count*16/d["elapsed"]) < 1e-6
            assert hashes.setdefault(name, d["sha256"]) == d["sha256"]
            assert not record or record[-1]["started"] < d["startedUtc"]
            assert d["clock"] == ("QueryPerformanceCounter" if d["platform"].startswith("Windows")
                                  else "CLOCK_MONOTONIC_RAW")
            key = (d["platform"], d["list"], d["valueHash"], d["clock"])
            assert fixed is None or key == fixed
            fixed = key
            if name == "legacy":
                assert "1.13.21-obhod.5" in d["version"], f
            else:
                version = json.loads(d["version"])["version"]
                assert version == ("0.1.2-experimental" if name == "A" else "0.2.0-experimental")
            w = d["window"]
            assert w["seconds"] == seconds and w["verified"] == w["attempted"]
            assert 0 < w["completed"] <= w["verified"] <= w["completed"]+1
            assert w["bytes"] == w["completed"]*16*MIB and w["mibSec"] == w["completed"]*16/seconds
            assert w["finishMs"] >= 0 and w["perfElapsed"] > 0 and d["perfElapsed"] > 0
            events = d.get("memoryEvents", {})
            assert not any(events.get(k, 0) for k in ("oom", "oom_kill"))
            gib = count/64
            values = dict(start=d["startHostMs"], startPerf=d["startMs"],
                          elapsedRatio=d["perfElapsed"]/d["elapsed"],
                          windowRatio=w["perfElapsed"]/(seconds+w["finishMs"]/1000),
                          mibSec=d["mibSec"], windowMibSec=w["mibSec"],
                          cpuMsGiB=d["cpuPrecise"]*1000/gib, controllerMsGiB=d["controllerCpu"]*1000/gib,
                          peak=d["after"]["peak"]/MIB)
            values.update({"bulk"+k: v for k, v in percentiles(d["timings"]).items() if k.startswith("p")})
            values.update({k+"GiB": v/gib for k, v in d["counters"].items()})
            if "cgroupPeak" in d:
                values["cgroupPeak"] = d["cgroupPeak"]/MIB
            if "privateBytes" in d["after"]:
                values["private"] = d["after"]["privateBytes"]/MIB
            rows[name, i] = values
            record.append(dict(name=f.name, started=d["startedUtc"], raw=sha256(raw).hexdigest(),
                               values=values, verified=w["verified"], completed=w["completed"]))
    assert hashes["A"] != hashes["B"] and (not controls or hashes["B"] == hashes["direct"])
    expected = {x["name"] for x in record}
    assert {p.name for p in root.glob("*.json") if p.name != "report.json"} == expected
    scored = dict(n=trials, count=count, seconds=seconds, warmup=0, sha256=hashes, fixed=fixed,
                  values={}, flags=[], trials=record, result="PASS")
    for key in rows["A", 1]:
        group = {k: [rows[k, i][key] for i in range(1, trials+1)] for k in labels}
        summary = scored["values"][key] = {k: span(v) for k, v in group.items()}
        if all(group["A"]):
            diff = summary["pct"] = (summary["B"]["median"]/summary["A"]["median"]-1)*100
            summary["pairedPct"] = span([(b/a-1)*100 for a, b in zip(group["A"], group["B"])])
            if ((key in ("mibSec", "windowMibSec") and diff < -5) or
                    (key in ("peak", "private", "cgroupPeak", "cpuMsGiB", "cpuCyclesGiB") and diff > 5)):
                scored["flags"].append(key)
    return scored


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    p = ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("--controls", action="store_true")
    p.add_argument("--reverse", action="store_true")
    args = p.parse_args()
    report = summarize(**vars(args))
    (args.root/"report.json").write_text(json.dumps(report, indent=2)+"\n")
    for key in ("mibSec", "windowMibSec", "start", "cpuMsGiB", "controllerMsGiB", "peak", "private"):
        x = report["values"].get(key)
        if x:
            print(key, *(f"{k}={x[k]['median']:.3f}" for k in report["sha256"]), f"{x['pct']:+.2f}%")
    print("Investigate:", report["flags"])
