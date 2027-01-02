#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the household ledger and split activity, idle and extended quiet windows."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from statistics import median
from benchstats import percentiles

MIB = 1 << 20


@lru_cache(maxsize=32)
def expected_digest(size):
    assert size >= 0 and size % 32768 == 0
    h = hashlib.sha256()
    for _ in range(size // 32768):
        h.update(bytes(range(256))*128)
    return h.hexdigest()


def read_records(path, live):
    # Do not interpret the row currently being written as zero or failure.
    with path.open("rb") as f:
        for n, row in enumerate(f, 1):
            if live and not row.endswith(b"\n"):
                break
            r = json.loads(row)
            assert n == r["seq"], n
            yield r


def measures(r):
    p, g, c = r["proc"], r["go"], r["cgroup"]
    return dict(rssMiB=p["rss"]/MIB, peakMiB=p["peak"]/MIB, pssMiB=r["pssKiB"]/1024,
                cgroupMiB=c["current"]/MIB, heapMiB=g["heap"]/MIB, fd=p["fd"], threads=p["threads"],
                tcp=r["tcp"], udp=r["udp"], old=r["old"], held=g["heldOutbounds"],
                generations=g["oldGenerations"], goroutines=g["goroutines"], timers=g["probeTimers"])


def describe(rows):
    data = defaultdict(list)
    for r in rows:
        for name, number in measures(r).items():
            data[name].append(number)
    return {k: dict(n=len(nums), median=median(nums), min=min(nums), max=max(nums)) for k, nums in data.items()}


def analyze(folder, sha, live):
    phases, troughs = defaultdict(list), {}
    samples, times, acks, cycles = [], [], [], []
    cohort_bytes = passed = changes = outages = 0
    first_due = False
    total = Counter()
    start = exit_record = None
    elapsed, current, counter = 0, 0, 0
    for r in read_records(folder/"events.jsonl", live):
        kind, t, rev = r["event"], r["elapsed"], r["revision"]
        assert t >= elapsed and rev == current and exit_record is None, r["seq"]
        elapsed, counter = t, r["seq"]
        total[kind] += 1
        if first_due:
            assert kind == "connect" and r["actual"] == "AB"[current % 2]
            first_due = False
            passed += 1
        if kind == "start":
            assert start is None and r["sha256"] == sha and r["limit"] == 192*MIB
            start = r
        elif kind == "lists":
            assert len(set(r["sha256"])) == 9
        elif kind == "apply":
            changes += 1
            assert r["result"] == "applied" and r["active"] == f"r{changes}"
            assert r["to"] == changes and r["generation"] == changes + 1
            current, first_due = changes, True
            acks.append(r["ackMs"])
        elif kind == "connect":
            assert r["actual"] == r["expected"] and r["receiver"] == [r["expected"]]
        elif kind == "outage-recovered":
            assert r["cycle"] == outages+1 and r["exit"] == "AB"[current % 2]
            outages += 1
        elif kind == "cohorts":
            assert r["cycle"] == len(cycles)+1 and r["digests"] == [r["expected"]]*4
            assert expected_digest(r["bytesEach"]) == r["expected"]
            cohort_bytes += r["bytesEach"]*4
            cycles.append(r["ticks"])
        elif kind == "sample":
            assert start and r["started"] == start["started"] and r["pid"] == start["pid"]
            assert r["active"] == f"r{current}" and r["cgroup"]["events"]["oom"] == r["cgroup"]["events"]["oom_kill"] == 0
            phase = r["phase"]
            if samples:
                assert samples[-1]["go"]["totalAlloc"] <= r["go"]["totalAlloc"]
                assert samples[-1]["proc"]["cpu"] <= r["proc"]["cpu"]
            phases[phase].append(r)
            samples.append(r)
            times.append(t)
            if phase in ("idle", "released", "quiet", "final"):
                assert r["tcp"] == r["udp"] == r["old"] == r["go"]["oldGenerations"] == r["go"]["heldOutbounds"] == 0
                assert r["go"]["probeTimers"] == 1
                if phase == "idle":
                    troughs[r["cycle"]] = r
            elif phase.startswith("tcp-"):
                level = int(phase[4:])
                assert r["tcp"] >= level and r["udp"] == (26 if level == 132 else 0)
        elif kind == "exit":
            assert r["pid"] == start["pid"] and r["exit"] == 0
            exit_record = r
        else:
            raise RuntimeError(f"Unexpected event {kind} at row {counter}")
    assert start and samples
    reached = False
    if not live:
        info = json.loads((folder/"result.json").read_text())
        assert info["result"] == "PASS" and not first_due and info["sha256"] == sha and exit_record
        assert info["cycles"] == len(cycles) == outages and samples[-1]["phase"] == "final"
        assert len(info["exits"]) == 1 and info["exits"][0]["elapsedSec"] == exit_record["elapsedSec"]
        assert info["totals"]["usefulBytes"] == cohort_bytes and info["totals"]["applied"] == passed == changes
        assert total["lists"] == len(cycles)+1 and total["connect"] == info["totals"]["tcp"]
        assert all(phases[name] for name in ("released", "idle", "tcp-47", "tcp-75", "tcp-132", "retained"))
        reached = not info["pilot"] and exit_record["elapsedSec"] >= 86400
        assert info["timeGoal"] == reached and any(ticks == (3 if info["pilot"] else 18) for ticks in cycles)
    tail = samples[-1]
    rests = list(troughs.values())
    k = max(1, len(rests)//4)
    windows = [dict(firstCycle=group[0]["cycle"], lastCycle=group[-1]["cycle"], measurements=describe(group))
               for group in (rests[i:i+k] for i in range(0, len(rests), k)) if group]
    return dict(result="RUNNING" if live else "PASS", timeGoal=reached, sha256=sha, started=start["utc"],
                last=tail["utc"], lastPhase=tail["phase"], elapsedSec=exit_record["elapsedSec"] if exit_record else elapsed,
                wallSec=exit_record.get("wallSec") if exit_record else None,
                pid=start["pid"], counts=dict(total), samples=len(times), maxGapSec=max((b-a for a,b in zip(times,times[1:])), default=None),
                quietSec=sum(b["elapsed"]-a["elapsed"] for a,b in zip(samples,samples[1:]) if a["phase"] == "quiet"),
                firstFlows=passed, changes=changes, outages=outages, ackMs=percentiles(acks),
                attempts=tail["attempts"], probes=tail["probes"], totals=tail["totals"], cpuSec=tail["proc"]["cpu"],
                cyclesByTicks=dict(Counter(cycles)), verifiedBytes=cohort_bytes, cgroup=tail["cgroup"],
                end=measures(tail), idleWindows=windows, phases={name:describe(rows) for name,rows in phases.items()})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("binary", type=Path)
    p.add_argument("--live", action="store_true")
    a = p.parse_args()
    if not __debug__:
        raise SystemExit("Python assertions required")
    result = analyze(a.folder, hashlib.sha256(a.binary.read_bytes()).hexdigest(), a.live)
    name = "live.json" if a.live else "report.json"
    (a.folder/name).write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in {"phases","idleWindows","cgroup","ackMs"}}))
