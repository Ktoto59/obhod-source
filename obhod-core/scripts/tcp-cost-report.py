#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify delivery, TCP replacement counts, CPU and resource balances in tcp-cost-lab."""
from argparse import ArgumentParser
from functools import partial
from hashlib import sha256
import json
import math
from pathlib import Path

from benchstats import percentiles
from tun_records import analyze, records


def check(path, digest, pilot, i, reverse, *, connections, transport, only):
    modes = [only] if only else ["keep", "replace"]
    if not only and (i in (1, 4, 5)) != reverse:
        modes.reverse()
    seconds = 4 if pilot else (36 if only else 12)
    n = seconds*40
    payload = 9600*n
    totals = dict(applied=3, tcp=connections+3+(n if "replace" in modes else 0),
                  usefulBytes=len(modes)*payload)
    select, trial = records(path, digest, pilot, "tcp-cost-lab.py", totals)
    model, = select("model")
    assert model["stage"] == sha256(Path(__file__).with_name("turnover-lab.py").read_bytes()).hexdigest()
    assert model["connections"] == connections and model["transport"] == transport
    assert model["stages"] == modes and model["diagnostic"] is bool(only) and model["seconds"] == seconds
    phases = (["startup", "ready", "held"] + [m+"-"+k for m in modes for k in ("begin", "end", "settled")]
              + ["released", "idle"])
    samples = select("sample")
    assert [r["phase"] for r in samples] == phases
    links = select("interface")
    for s, fd in zip(samples, select("handles"), strict=True):
        phase = s["phase"]
        assert s["revision"] == (0 if phase == "startup" else 3)
        assert fd["phase"] == phase and s["seq"]+2 == fd["seq"]
        if phase in ("released", "idle"):
            assert s["old"] == s["tcp"] == s["udp"] == s["go"]["heldOutbounds"] == s["go"]["oldGenerations"] == 0
            assert s["go"]["probeTimers"] == 1
        elif phase != "startup":
            assert s["old"] == 8 and s["go"]["oldGenerations"] == 3 and s["udp"] == 0
            if not phase.endswith("-end"):
                assert s["tcp"] == connections
    events = select("usage")
    assert [u["mode"] for u in events] == ["hold", *modes]
    costs = {}
    for u in events:
        costs[u["mode"]] = values = {k: u["after"][k]-u["before"][k]
                                     for k in ("usage_usec", "user_usec", "system_usec")}
        assert min(values.values()) >= 0 and u["elapsedNs"] > 0
        values["wallNs"] = u["elapsedNs"]
    assert samples[1]["seq"] < events[0]["seq"] < samples[2]["seq"]
    assert samples[1]["totals"] == samples[2]["totals"]
    summary = trial["points"]
    summary["hold"] = dict(cpuUsPerSec=costs["hold"]["usage_usec"]*1e9/costs["hold"]["wallNs"],
                           fd=samples[2]["proc"]["fd"], goroutines=samples[2]["go"]["goroutines"],
                           rssKiB=samples[2]["proc"]["rss"]/1024)
    expected = sha256()
    for j in range(n):
        expected.update(j.to_bytes(4, "big")+bytes(range(256))*37+bytes(124))
    for j, (mode, row) in enumerate(zip(modes, select("delivery"), strict=True)):
        offset = 3+3*j
        before, after, settled = samples[offset:offset+3]
        assert before["seq"] < row["seq"] < after["seq"] < settled["seq"] < events[j+1]["seq"]
        assert row["mode"] == mode and row["seconds"] == seconds and row["digest"] == expected.hexdigest()
        assert len(row["deliveryMs"]) == len(row["lagMs"]) == n
        assert min(row["deliveryMs"]) > 0 and all(math.isfinite(t) for t in row["lagMs"])
        # The sleep clock can advance faster than CLOCK_MONOTONIC_RAW on WSL.
        assert row["lagMs"][0] >= 0
        opens = n if mode == "replace" else 0
        assert len(row["opensMs"]) == opens == after["totals"]["tcp"]-before["totals"]["tcp"]
        assert after["totals"]["usefulBytes"]-before["totals"].get("usefulBytes", 0) == payload
        wall = row["elapsedNs"]/1e9
        usage = costs[mode]
        assert wall > 0 and 0 < row["cpuUs"] <= usage["usage_usec"]
        point = summary[mode] = dict(cpuUs=row["cpuUs"], cpuUsPerBlock=row["cpuUs"]/n,
                                     observedSystemUsPerBlock=usage["system_usec"]/n,
                                     observedUserUsPerBlock=usage["user_usec"]/n,
                                     extraUs=usage["usage_usec"]-row["cpuUs"],
                                     p95=percentiles(row["deliveryMs"])["p95"],
                                     lag95=percentiles(row["lagMs"])["p95"], minLag=min(row["lagMs"]),
                                     early=sum(t < 0 for t in row["lagMs"]),
                                     seconds=wall, rateMbps=payload*8/wall/1e6,
                                     rssKiB=settled["proc"]["rss"]/1024, heap=settled["go"]["heap"],
                                     goroutines=settled["go"]["goroutines"], fd=settled["proc"]["fd"])
        if opens:
            assert min(row["opensMs"]) > 0
            point["open95"] = percentiles(row["opensMs"])["p95"]
        for field in ("totalAlloc", "mallocs", "gc", "pauseNs"):
            point[field] = after["go"][field]-before["go"][field]
            assert point[field] >= 0
        for field in ("tx_packets", "rx_packets", "tx_bytes", "rx_bytes"):
            point[field] = links[offset+1][field]-links[offset][field]
            assert point[field] >= (payload if field.endswith("bytes") else 1)
        if point["lag95"] > 25 or point["minLag"] < -1 or not seconds*.95 <= wall <= seconds*1.05:
            trial["investigate"].append(mode+".pacing")
    trial["usage"] = costs
    trial["idle"] = samples[-1]["proc"]
    return trial


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    p.add_argument("--pilot", action="store_true")
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--connections", type=int, choices=(44, 80, 140), required=True)
    p.add_argument("--transport", choices=("https", "socks5"), default="https")
    args = p.parse_args()
    reader = partial(check, connections=args.connections, transport=args.transport, only=None)
    result = analyze(args.folder, args.a, args.b, args.pilot, args.reverse, reader,
                     {"cpuUs", "p95", "rssKiB", "totalAlloc", "heap"})
    result.update(connections=args.connections, transport=args.transport, diagnostic=False)
    with (args.folder/"report.json").open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2, allow_nan=False)
    print(result["result"], result["pairs"], result["investigate"])


if __name__ == "__main__":
    main()
