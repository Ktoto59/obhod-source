#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify complete warm and scored HTTPS workload pairs from isolated TUN fixtures."""
from hashlib import sha256

from benchstats import percentiles
from tun_records import main, records


def check(path, digest, pilot, i, reverse):
    seconds = 4 if pilot else 12
    n = seconds*40
    totals = dict(tcp=101+n, applied=3, usefulBytes=2*n*9600)
    select, trial = records(path, digest, pilot, "turnover-lab.py", totals)
    order = ["keep", "replace"]
    if (i in (1, 4, 5)) != reverse:
        order.reverse()
    model, = select("model")
    assert model["stages"] == order
    phases = (["startup"] + [s+"-"+k for s in order for k in ("begin", "end", "settled")] + ["released", "idle"])
    samples = select("sample")
    assert [r["phase"] for r in samples] == phases
    links = select("interface")
    for s, fd in zip(samples, select("handles"), strict=True):
        assert s["revision"] == (0 if s["phase"] == "startup" else 3)
        assert fd["phase"] == s["phase"] and s["seq"]+2 == fd["seq"]
        if s["phase"] in ("released", "idle"):
            assert s["old"] == s["tcp"] == s["udp"] == s["go"]["heldOutbounds"] == s["go"]["oldGenerations"] == 0
            assert s["go"]["probeTimers"] == 1
        elif s["phase"] != "startup":
            assert s["old"] == 8 and s["go"]["oldGenerations"] == 3
            if not s["phase"].endswith("-end"):
                assert s["tcp"] == 98
    expected = sha256()
    for j in range(n):
        expected.update(j.to_bytes(4, "big")+bytes(range(256))*37+bytes(124))
    summary = trial['points']
    for index, (mode, row) in enumerate(zip(order, select("delivery"), strict=True)):
        off = 1 + index*3
        before, after = samples[off:off+2]
        assert before["seq"] < row["seq"] < after["seq"] and row["mode"] == mode
        opens = n if mode == "replace" else 0
        assert len(row["opensMs"]) == opens == after["totals"]["tcp"]-before["totals"]["tcp"]
        assert row["seconds"] == seconds and expected.hexdigest() == row["digest"]
        assert len(row["deliveryMs"]) == len(row["lagMs"]) == n
        assert min(row["deliveryMs"]) > 0 and row["cpuUs"] > 0
        elapsed = row["elapsedNs"]/1e9
        assert elapsed > 0
        payload = n*9600
        item = summary[mode] = dict(cpuUs=row["cpuUs"], cpuUsPerBlock=row["cpuUs"]/n, seconds=elapsed,
                                   rateMbps=payload*8/elapsed/1e6, rssKiB=after["proc"]["rss"]/1024,
                                   pssKiB=after["pssKiB"], heap=after["go"]["heap"], fd=after["proc"]["fd"],
                                   goroutines=after["go"]["goroutines"],
                                   alloc=after["go"]["totalAlloc"]-before["go"]["totalAlloc"],
                                   gc=after["go"]["gc"]-before["go"]["gc"],
                                   p95=percentiles(row["deliveryMs"])["p95"], lag95=percentiles(row["lagMs"])["p95"])
        for direction in ("tx", "rx"):
            for counter in ("bytes", "errors", "dropped"):
                k = direction+"_"+counter
                value = links[off+1][k]-links[off][k]
                if counter == "bytes":
                    assert value >= payload
                item[k] = value
        if item["lag95"] > 25 or elapsed > seconds*1.05:
            trial["investigate"].append(mode+".pacing")
    return trial


if __name__ == "__main__":
    main(__doc__, check, {"rssKiB", "pssKiB", "heap", "cpuUs", "p95"})
