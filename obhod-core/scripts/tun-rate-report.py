#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify each echo, pacing, flow lifetime and per-link counters for tun-rate-lab.py."""
from argparse import ArgumentParser
from functools import lru_cache
from hashlib import sha256
import importlib
import json
from pathlib import Path
from statistics import median

from benchstats import percentiles

burst = importlib.import_module("burst-report")
STREAMS = 4
MIB = 1 << 20


@lru_cache(maxsize=4)
def expected(duration, per_stream=14):
    results = []
    for i in range(STREAMS):
        h = sha256()
        for number in range(i, duration * STREAMS * per_stream, STREAMS):
            h.update(number.to_bytes(8, 'big'))
            h.update((bytes(range(256)) * 128)[8:])
        results.append(h.hexdigest())
    return results


def phase(rows, bulk, name, duration, per_stream, connections, udp):
    per_second = STREAMS * per_stream
    samples = [r for r in rows if r.get("phase") in (name + "-start", name)]
    snapshots = [r for r in samples if r["event"] == "sample"]
    assert [s["phase"] for s in snapshots] == [name + "-start"] + [name] * duration
    assert all(s["tcp"] == connections and s["udp"] == udp and s["old"] == 8 and
               s["go"]["oldGenerations"] == 3 for s in snapshots)
    tcp = [r for r in samples if r["event"] == "net"]
    links = [r for r in samples if r["event"] == "interface"]
    assert [r["seq"] for r in tcp] == [r["seq"] + 1 for r in links]
    assert all(x[k] <= y[k] for k in ("InSegs", "OutSegs", "RetransSegs", "InErrs")
               for x, y in zip(tcp, tcp[1:]))
    counters = burst.link_totals(samples, links[0]["index"])
    assert bulk["mode"] == name and duration <= bulk["seconds"] <= duration * 1.05
    assert bulk["monoSeconds"] > 0
    streams = bulk["streams"]
    assert [r["digest"] for r in streams] == expected(duration, per_stream)
    assert all(r["bytes"] == 32768 * per_stream * duration and len(r["rttUs"]) == per_stream * duration
               for r in streams)
    assert sum(r["bytes"] for r in streams) == bulk["bytes"] == 32768 * per_second * duration
    rtt = percentiles([v for r in streams for v in r["rttUs"]])
    schedule = [r for r in rows if r["event"] == "schedule" and r["mode"] == name]
    assert [r["second"] for r in schedule] == list(range(1, duration + 1))
    assert all(len(r["lateUs"]) == per_second for r in schedule)
    slips = percentiles([v for r in schedule for v in r["lateUs"]])
    assert min(slips["min"], rtt["min"]) >= 0
    cpu = snapshots[-1]["proc"]["cpu"] - snapshots[0]["proc"]["cpu"]
    assert cpu >= 0 and snapshots[0]["seq"] < schedule[0]["seq"] < snapshots[-1]["seq"] < bulk["seq"]
    return dict(**counters, durationSec=bulk["seconds"], monoSec=bulk["monoSeconds"], bytes=bulk["bytes"],
                payloadMbps=8e-6*bulk["bytes"]/bulk["seconds"], cpuSec=cpu,
                medianRssKiB=median(r["proc"]["rss"] for r in snapshots)/1024,
                maxRssKiB=max(r["proc"]["rss"] for r in snapshots)/1024,
                retransSegments=tcp[-1]["RetransSegs"]-tcp[0]["RetransSegs"],
                tcpErrors=tcp[-1]["InErrs"]-tcp[0]["InErrs"],
                p50Us=rtt["p50"], p95Us=rtt["p95"], p99Us=rtt["p99"], maxUs=rtt["max"],
                lateP95Us=slips["p95"], lateMaxUs=slips["max"],
                dropIntervals=sum(a["tx_dropped"] < b["tx_dropped"] for a, b in zip(links, links[1:])),
                maxTxDropped=max(b["tx_dropped"] - a["tx_dropped"] for a, b in zip(links, links[1:])))


def one(path, core, pilot, pulse_first, per_stream, connections, udp):
    data = path.read_bytes()
    rows = [json.loads(line) for line in data.splitlines()]
    assert [r["seq"] for r in rows] == list(range(1, len(rows) + 1))
    assert all(x["elapsed"] <= y["elapsed"] for x, y in zip(rows, rows[1:]))
    assert rows[-1]["event"] == "result" and rows[-1]["result"] == "PASS"
    assert rows[-2]["event"] == "exit" and rows[-2]["code"] == 0 and rows[-2]["routesRestored"]
    assert rows[0]["event"] == "lists" and len(rows[0]["sha256"]) == 9
    start, = [r for r in rows if r["event"] == "start"]
    model, = [r for r in rows if r["event"] == "model"]
    assert start["sha256"] == core and start["pilot"] is pilot
    assert start["limit"] == 192*MIB and start["gomaxprocs"] == "2" and len(start["cpus"]) == 2
    modes = ["pulse", "smooth"] if pulse_first else ["smooth", "pulse"]
    duration = 3 if pilot else 60
    assert model["modes"] == modes and model["duration"] == duration
    assert model["rateClock"] == "CLOCK_MONOTONIC_RAW" and model["cooldownClock"] == "CLOCK_MONOTONIC"
    assert model["block"] == 32768 and model["perStream"] == per_stream and model["tcp"] == connections
    assert model["udp"] == udp
    assert [r["to"] for r in rows if r["event"] == "apply"] == [1, 2, 3]
    for i, item in enumerate(rows):
        if item["event"] == "apply":
            assert item["result"] == "applied" and item["active"] == "r" + str(item["to"])
            assert item["generation"] == item["to"] + 1
            assert rows[i+1]["event"] == "connect" and rows[i+1]["actual"] == "AB"[item["to"] % 2]
        if item["event"] == "connect":
            assert [item["actual"]] == item["receiver"] == ["AB"[item["revision"] % 2]]
            assert item["actual"] == item["expected"]
        if item["event"] == "sample":
            assert item["pid"] == start["pid"] and item["started"] == start["started"]
        if item["event"] in {"sample", "exit"}:
            assert item["cgroup"]["events"]["oom"] == item["cgroup"]["events"]["oom_kill"] == 0
    assert sum(r["event"] == "connect" for r in rows) == connections + 3
    assert rows[-1]["totals"] == dict(tcp=connections+3, udp=udp*(1+2*duration), applied=3,
                                     usefulBytes=2*duration*per_stream*STREAMS*32768)
    last = [r for r in rows if r["event"] == "sample"][-1]
    assert last["phase"] == ("cool-8" if pilot else "cool-65")
    assert last["old"] == last["tcp"] == last["udp"] == 0
    assert last["go"]["oldGenerations"] == last["go"]["heldOutbounds"] == 0
    assert last["go"]["probeTimers"] == 1
    total = burst.link_totals(rows, start["index"])
    bulk = [r for r in rows if r["event"] == "bulk"]
    phases = {m: phase(rows, b, m, duration, per_stream, connections, udp)
              for m, b in zip(modes, bulk, strict=True)}
    return dict(start=start["utc"], raw=sha256(data).hexdigest(), phases=phases, counters=total,
                inputs=dict(lists=rows[0]["sha256"], cpus=start["cpus"], os=start["os"], script=model["script"],
                            harness=start["harness"], mtu=total["mtu"], txqlen=total["txqlen"]))

def analyze(folder, a, b, pilot=False, reverse=False, per_stream=14, connections=53, udp=2):
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    pairs = 0 if pilot else 6
    files = {k: sha256(v.read_bytes()).hexdigest() for k, v in zip("AB", (a, b))}
    assert files["A"] != files["B"] and len(list(folder.glob("*.jsonl"))) == 2*(pairs+1)
    trials = {}
    origin = None
    for i in range(pairs+1):
        for key in ("BA" if bool(i % 2) == reverse else "AB"):
            label = f"{key}-{i}"
            item = one(folder/(label + ".jsonl"), files[key], pilot, bool(i % 2), per_stream, connections, udp)
            if trials:
                assert previous < item["start"]
                assert item["inputs"] == origin
            else:
                origin = item["inputs"]
            previous = item["start"]
            trials[label] = item
    flags = []
    metrics = {}
    if pairs:
        for mode in ("pulse", "smooth"):
            summary = metrics[mode] = {}
            for k in trials["A-0"]["phases"][mode]:
                ref, new = [[trials[f"{side}-{i}"]["phases"][mode][k] for i in range(1, pairs+1)] for side in "AB"]
                stats = summary[k] = dict(A=burst.span(ref), B=burst.span(new),
                                          pairedDelta=[v-u for u, v in zip(ref, new)])
                if median(ref) > 0:
                    pct = stats["pct"] = 100*(median(new)/median(ref)-1)
                    if (pct < -5 and k == "payloadMbps") or (pct > 5 and k in
                            ("p95Us", "cpuSec", "medianRssKiB", "maxRssKiB")):
                        flags.append(mode+"."+k)
                if k in ("tx_dropped", "rx_dropped", "tx_errors", "rx_errors", "tcpErrors") and max(ref+new):
                    flags.append(mode+"."+k)
    return dict(result="PASS", sha256=files, pairs=pairs, reverse=reverse, perStream=per_stream, tcp=connections,
                udp=udp, trials=trials, metrics=metrics, investigate=flags)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("a", type=Path)
    parser.add_argument("b", type=Path)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--per-stream", type=int, choices=(4, 14, 21, 28, 40, 53, 61), default=14)
    parser.add_argument("--tcp", type=int, choices=(53, 78, 79, 96, 99, 109), default=53)
    parser.add_argument("--udp", type=int, choices=(2, 3, 27, 52), default=2)
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    result = analyze(args.folder, args.a, args.b, args.pilot, args.reverse, args.per_stream, args.tcp, args.udp)
    (args.folder/"report.json").write_text(json.dumps(result, indent=2, allow_nan=False)+"\n")
    print(result["result"], "pairs", result["pairs"], "investigate", result["investigate"])
