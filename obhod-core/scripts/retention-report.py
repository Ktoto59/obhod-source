#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Recompute growth windows and final balances from a retention-lab run."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from accept import DATA
from benchstats import percentiles


def summarize(filename, binary, *, cycles, changes, idle, final_idle, profile=None):
    raw = filename.read_bytes()
    data = json.loads(raw)
    assert data["result"] == "PASS" and data["exit"] == 0
    assert data["sha256"] == sha256(binary.read_bytes()).hexdigest()
    assert data["diagnostic"] == bool(profile) and data["changes"] == changes
    assert data["idle"] == idle and data["finalIdle"] == final_idle
    samples = data["samples"]
    windows = data["platform"].startswith("Windows")
    resource = "handles" if windows else "fd"
    interval = (changes+49)//50
    expected = cycles*interval
    assert data["counts"] == dict(applied=cycles*changes, routeChecks=expected, conflicts=expected,
                                  rejected=expected, noop=expected)
    assert len(data["cycles"]) == cycles
    assert samples[0]["tag"] == "startup" and samples[-1]["tag"] == "final"
    assert [s["tag"] for s in samples[1:-1]] == (["load"]*interval+["held", "released", "idle"])*cycles
    for n, item in enumerate(data["cycles"], 1):
        assert n == item["cycle"] and item["sha256"] == sha256(DATA).hexdigest()
        assert item["ackMs"]["n"] == item["applyMs"]["n"] == changes
        assert item["idleSec"] >= idle
    checkpoints = []
    last = -1
    for n, s in enumerate(samples):
        assert s["seconds"] > last and s["go"]["probeTimers"] == 1
        last = s["seconds"]
        assert s["cycle"] == (min(cycles, (n-1)//(interval+3)+1))
        if s["tag"] in ("load", "held"):
            assert s["old"] > 0 and s["go"]["oldGenerations"] > 0
        else:
            assert s["old"] == s["udp"] == s["tcp"] == 0
            assert s["go"]["oldGenerations"] == s["go"]["heldOutbounds"] == 0
        if s["tag"] == "idle":
            assert s["changes"] == s["cycle"]*changes
            assert s["go"]["goroutines"] <= samples[0]["go"]["goroutines"]+2
        if data["groupMiB"]:
            assert s["groupBytes"] > 0 and s["memoryEvents"]["oom"] == s["memoryEvents"]["oom_kill"] == 0
        if "checkpoint" in s:
            checkpoints.append(s["checkpoint"])
    assert data["elapsedSec"] >= last and data["elapsedSec"] >= (cycles-1)*idle+max(idle, final_idle)
    if data["groupMiB"]:
        assert data["events"]["oom"] == data["events"]["oom_kill"] == 0 and data["groupPeak"] > 0
    load = [x for x in samples if x["tag"] == "load"]
    idle_rows = [x for x in samples if x["tag"] == "idle"]
    values = [s[resource] for s in load]
    mid, late = len(load)//2, max(1, len(load)//5)
    growth = median(values[-late:])-median(values[mid:mid+late])
    assert data["growth"] == dict(metric=resource, inLoad=percentiles(values), midToEnd=growth,
                                 idle=[x[resource] for x in idle_rows])
    assert growth <= (24 if windows else 3)
    result = dict(result="PASS", sha256=data["sha256"], source=sha256(raw).hexdigest(),
                  platform=data["platform"], diagnostic=bool(profile), counts=data["counts"],
                  duration=data["elapsedSec"], samples=len(samples), heldDownloads=cycles,
                  pipeWaits=data["pipeWaits"], cliObserverMs=percentiles([s["sampleMs"] for s in load]),
                  growth=data["growth"], windows={}, quiet=[], observedPeak={})
    for key in ("peak", "rss", "pss", "privateBytes", "workingSet", "groupBytes", resource):
        if key in samples[0]:
            result["observedPeak"][key] = max(s[key] for s in samples)
    if not windows:
        result["hostAvailableMin"] = min(s["hostAvailable"] for s in samples)
    for key, rows in [("early", load[:late]), ("middle", load[mid:mid+late]), ("late", load[-late:])]:
        res = result["windows"][key] = dict(changes=[rows[0]["changes"], rows[-1]["changes"]], n=len(rows))
        fields = (resource, "workingSet", "privateBytes") if windows else (resource, "rss", "pss", "threads")
        res.update({k: median([s[k] for s in rows]) for k in fields})
        res.update({k: median([s["go"][k] for s in rows]) for k in ("heap", "goroutines", "oldGenerations")})
        if windows:
            res["types"] = {k: median([s["handleTypes"].get(k, 0) for s in rows])
                            for k in sorted(set().union(*(s["handleTypes"] for s in rows)))}
    for s in [samples[0], *idle_rows, samples[-1]]:
        entry = {k: s[k] for k in ("cycle", "tag", "seconds", resource, "go")}
        if windows:
            entry.update(threads=s["osThreads"], types=s["handleTypes"], mapped=s["addressSpace"],
                         ws=s["workingSet"], private=s["privateBytes"],
                         skew=sum(s["handleTypes"].values())-s[resource])
        else:
            entry.update(threads=s["threads"], rss=s["rss"], pss=s["pss"])
        result["quiet"].append(entry)
    if windows:
        delta = Counter(samples[-1]["handleTypes"])
        delta.subtract(samples[0]["handleTypes"])
        result["startupToFinal"] = {k: v for k, v in delta.items() if v}
    if profile:
        assert checkpoints == list(range(1, 2*cycles+3))
        times = [json.loads(row) for row in (profile/"runtime.jsonl").read_text().splitlines()]
        assert [r["checkpoint"] for r in times if r["checkpoint"] > 0] == checkpoints
        assert times[-1]["checkpoint"] == -1
        paths = [profile/f"{n}-{key}.pprof" for n in checkpoints
                 for key in ("heap", "block", "goroutine", "threadcreate")]
        paths.extend((profile/"cpu.pprof", profile/"runtime.jsonl"))
        assert all(p.stat().st_size > 0 for p in paths)
        result["profiles"] = {p.name: sha256(p.read_bytes()).hexdigest() for p in paths}
        result["runtime"] = dict(samples=len(times), checkpoints=[r for r in times if r["checkpoint"]],
                                 maxima={k: max(r[k] for r in times) for k in
                                         ("heapAlloc", "heapSys", "stackSys", "sys", "goroutines", "heapObjects")})
    else:
        assert not checkpoints
    return result


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("filename", type=Path)
    p.add_argument("binary", type=Path)
    p.add_argument("--changes", type=int, required=True)
    p.add_argument("--cycles", type=int, required=True)
    p.add_argument("--idle", type=float, default=35)
    p.add_argument("--final-idle", type=float, default=90)
    p.add_argument("--profile", type=Path)
    args = p.parse_args()
    report = summarize(**vars(args))
    args.filename.with_suffix(".report.json").write_text(json.dumps(report, indent=2)+"\n")
    print(report["counts"], report["growth"], "observerMs", round(report["cliObserverMs"]["p50"], 2))
    print("final", report["quiet"][-1], "startupToFinal", report.get("startupToFinal"))
