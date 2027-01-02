#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Recheck the traffic and recovery ledger for the isolated System TUN burst."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

MIB = 1 << 20


def pending(rows, mode, window, resolver, servers):
    def events(name):
        return [row for row in rows if row["event"] == name]

    baseline, old, generations, peak = {
        "1113": (77, 12, 3, 163),
        "1205": (61, 8, 3, 147),
        "0816": (111, 4, 2, 168),
    }[window]
    n = 1 if mode == "single" else servers
    model, = events("model")
    assert model["window"] == window and (model["transport"], model["resolver"]) == ("https", resolver)
    assert (model["upstreams"], model["mode"]) == (n, mode)
    checked, = events("verified")
    assert (checked["held"], checked["queries"]) == (baseline, 124)
    wait, = events("waiting")
    ready, = events("connected")
    assert wait["accepted"] == ready["accepted"] == peak-baseline
    assert ready["exit"] == "AB"[generations % 2]
    assert len(events("connect")) == baseline+generations
    size = baseline*(32768+len("original-")+1)
    assert rows[-1]["totals"] == dict(tcp=baseline+generations, applied=generations, usefulBytes=size)
    samples = events("sample")
    phases = ["startup", "steady", "tcp-handshake", "tcp-established", "tcp-released"]
    phases += [f"dns-{count}-{step}" for count in (60, 64) for step in ("first", "all", "released")]
    phases += ["before-close", "released", "idle"]
    assert [r["phase"] for r in samples] == [r["phase"] for r in events("handles")] == phases
    fields = {}
    for row, opened in zip(samples, events("handles")):
        stage = row["phase"]
        revision = 0 if stage == "startup" else generations
        assert row["revision"] == opened["revision"] == revision and row["active"] == f"r{revision}"
        kinds = opened["classes"]
        assert set(kinds) <= {"pipe", "socket", "anon_inode", "other", "closed"}
        assert "socket" in kinds and all(type(n) is int and n > 0 for n in kinds.values())
        if stage in ("released", "idle"):
            assert row["tcp"] == row["udp"] == row["old"] == 0
            assert row["go"]["oldGenerations"] == row["go"]["heldOutbounds"] == 0
            assert row["go"]["probeTimers"] == 1
        elif stage != "startup":
            tcp = peak if stage in ("tcp-handshake", "tcp-established") else baseline
            assert (row["tcp"], row["udp"], row["old"], row["go"]["oldGenerations"]) == (tcp, 0, old, generations)
        # Status and /proc are sampled consecutively. Short probes may end in between.
        fields[stage+".sockets"] = kinds["socket"]
        fields[stage+".pipes"] = kinds.get("pipe", 0)
        fields[stage+".classified"] = sum(kinds.values())
        fields[stage+".current"] = row["cgroup"]["current"]/MIB
        fields[stage+".cpu"] = row["proc"]["cpu"]
        fields[stage+".fd"] = row["proc"]["fd"]
        fields[stage+".go"] = row["go"]["goroutines"]
        fields[stage+".rss"] = row["proc"]["rss"]/MIB
        fields[stage+".heap"] = row["go"]["heap"]/MIB
    counts = (60, 64)
    assert [(r["questions"], r["index"]) for r in events("upstream")] == [
        (count, idx) for count in counts for idx in range(n)]
    assert [(r["count"], r["attempts"]) for r in events("answered")] == [(count, count*n) for count in counts]
    assert [(r["winners"], r["losers"]) for r in events("cancelled")] == (
        [(count, count*(n-1)) for count in counts] if resolver == "https" else [])
    for r in events("answered"):
        fields[f'dns-{r["count"]}.barrierSec'] = r["seconds"]
    return fields


def link_totals(rows, index):
    links = [r for r in rows if r["event"] == "interface"]
    samples = [r for r in rows if r["event"] == "sample"]
    if not links or [(r["seq"], r["phase"]) for r in links] != [
            (r["seq"]+1, r["phase"]) for r in samples]:
        raise ValueError("incomplete TUN counters")
    fields = [side + "_" + key for side in ("tx", "rx") for key in ("bytes", "packets", "errors", "dropped")]
    for row in links:
        assert row["index"] == index and row["mtu"] == links[0]["mtu"] > 0
        assert row["txqlen"] == links[0]["txqlen"] >= 0 and row["readUs"] > 0
        assert all(type(row[k]) is int and row[k] >= 0 for k in fields)
    for a, b in zip(links, links[1:]):
        assert all(b[k] >= a[k] for k in fields), "TUN counter reset"
    totals = {k: links[-1][k]-links[0][k] for k in fields}
    assert all(totals[side+"_"+key] > 0 for side in ("tx", "rx") for key in ("bytes", "packets"))
    return dict(**totals, readUs=median(r["readUs"] for r in links), txqlen=links[0]["txqlen"], mtu=links[0]["mtu"])


def one(file, binary, pilot, case=None):
    rows = [json.loads(line) for line in file.read_bytes().splitlines()]
    assert [r["seq"] for r in rows] == list(range(1, len(rows)+1))
    assert all(x["elapsed"] <= y["elapsed"] for x, y in zip(rows, rows[1:]))
    assert rows[-1]["event"] == "result" and rows[-1]["result"] == "PASS"
    assert rows[-2]["event"] == "exit" and rows[-2]["code"] == 0 and rows[-2]["routesRestored"]
    start, = [r for r in rows if r["event"] == "start"]
    assert start["sha256"] == binary and start["pilot"] == pilot
    assert start["limit"] == 192*MIB and start["gomaxprocs"] == "2" and len(start["cpus"]) == 2
    revisions = [1, 2] if case and case[1] == "0816" else [1, 2, 3]
    assert [r["to"] for r in rows if r["event"] == "apply"] == revisions
    for n, r in enumerate(rows):
        if r["event"] == "apply":
            assert r["result"] == "applied" and r["active"] == f"r{r['to']}" and r["generation"] == r["to"]+1
            assert rows[n+1]["event"] == "connect" and rows[n+1]["actual"] == "AB"[r["to"] % 2]
        if r["event"] == "connect":
            assert r["actual"] == r["expected"] and r["receiver"] == [r["expected"]]
        if r["event"] == "sample":
            assert (r["pid"], r["started"]) == (start["pid"], start["started"])
            assert r["cgroup"]["events"]["oom"] == r["cgroup"]["events"]["oom_kill"] == 0
    total = rows[-1]["totals"]
    samples = [r for r in rows if r["event"] == "sample"]
    states = {r["phase"]: r for r in samples}
    if case:
        extra = pending(rows, *case)
        final = states["idle"]
    else:
        seconds = 2 if pilot else 12
        assert total["outages"] == 1 and total["applied"] == 3 and total["dns"] == seconds*12
        assert total["udp"] == 34*(seconds+2)+1 and total["tcp"] == 111
        chunks = seconds*21
        digest = sha256(bytes(range(256)) * (128*chunks)).hexdigest()
        load, = [r for r in rows if r["event"] == "bulk"]
        assert load["expected"] == digest and load["digests"] == [digest]*4
        assert load["total"] == total["usefulBytes"] == 4*chunks*32768
        assert [states[f"tcp-{x}"]["tcp"] for x in (40, 80, 106)] == [40, 80, 106]
        assert sum(x["phase"] == "burst" for x in samples) == seconds
        for r in samples:
            if r["phase"] in ("tcp-106", "burst"):
                assert (r["tcp"], r["udp"], r["old"], r["go"]["oldGenerations"]) == (106, 34, 10, 2)
        assert states["cutover"]["udp"] == 35 and states["cutover"]["old"] == 140
        final = states["cool-11" if pilot else "cool-90"]
        assert final["tcp"] == final["udp"] == final["old"] == 0
        assert final["go"]["oldGenerations"] == final["go"]["heldOutbounds"] == 0
        assert final["go"]["probeTimers"] == 1
        extra = dict(payloadMbps=load["total"]*8e-6/load["seconds"])
    assert rows[-2]["cgroup"]["events"]["oom_kill"] == rows[-2]["cgroup"]["events"]["oom"] == 0
    result = dict(peak=max(r["proc"]["peak"] for r in samples)/MIB,
                  peakPss=max(r["pssKiB"] for r in samples)/1024,
                  peakAnon=max(r["proc"]["anon"] for r in samples)/MIB,
                  cgroupPeak=rows[-2]["peak"]/MIB,
                  availableMin=min(r["hostAvailableKiB"] for r in samples)/1024,
                  peakFd=max(r["proc"]["fd"] for r in samples),
                  alloc=final["go"]["totalAlloc"]/MIB, cpu=final["proc"]["cpu"],
                  releasedRSS=final["proc"]["rss"]/MIB, releasedFD=final["proc"]["fd"],
                  allocatedMax=max(r["go"]["heap"] for r in samples)/MIB,
                  gc=final["go"]["gc"], pause=final["go"]["pauseNs"]/1e6)
    result.update(extra)
    result.update(link_totals(rows, start["index"]))
    for k, r in states.items():
        result[k+".pss"] = r["pssKiB"]/1024
        result[k+".rss"] = r["proc"]["rss"]/MIB
        result[k+".heap"] = r["go"]["heap"]/MIB
    return dict(start=start["utc"], totals=total, raw=sha256(file.read_bytes()).hexdigest(),
                values=result, initialLists=rows[0]["sha256"])


def span(values):
    return dict(median=median(values), min=min(values), max=max(values))


def analyze(folder, a, b, reverse=False, pairs=6, pilot=False, case=None):
    if not __debug__:
        raise RuntimeError("enable assertions")
    binaries = {k: sha256(v.read_bytes()).hexdigest() for k, v in zip("AB", (a, b))}
    assert binaries["A"] != binaries["B"]
    rows = {}
    previous, lists = "", None
    suffix = "-"+case[0] if case else ""
    assert len(list(folder.glob("*"+suffix+".jsonl"))) == 2*(pairs+1)
    for i in range(pairs+1):
        for k in ("BA" if bool(i % 2) == reverse else "AB"):
            label = f"{k}-{i}"
            v = one(folder/(label+suffix+".jsonl"), binaries[k], pilot, case)
            assert v["start"] > previous
            assert lists is None or lists == v["initialLists"]
            previous, lists = v["start"], v["initialLists"]
            rows[label] = v
    result = dict(result="PASS", sha256=binaries, n=pairs, pilot=pilot, trials=rows, values={}, flags=[])
    if pairs:
        for name in rows["A-0"]["values"]:
            a, b = [[rows[f"{k}-{i}"]["values"][name] for i in range(1, pairs+1)] for k in "AB"]
            stat = result["values"][name] = dict(A=span(a), B=span(b))
            if median(a):
                delta = stat["pct"] = 100*(median(b)/median(a)-1)
                if name in ("peak", "peakPss", "peakAnon", "cgroupPeak", "alloc", "cpu", "releasedRSS") and delta > 5:
                    result["flags"].append(name)
    return result


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    p.add_argument("--pilot", action="store_true")
    p.add_argument("--pairs", type=int, default=6)
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--pending", choices=("udp", "https"), help="DNS type for the delayed-reply experiment")
    p.add_argument("--window", choices=("1113", "1205", "0816"), default="1113")
    p.add_argument("--servers", type=int, choices=(2, 3, 4), default=3)
    args = p.parse_args()
    inputs = (args.folder, args.a, args.b, args.reverse, args.pairs, args.pilot)
    if args.pending:
        modes = ("parallel", "single", "balanced")
        assert len(list(args.folder.glob("*.jsonl"))) == 6*(args.pairs+1)
        groups = {m: analyze(*inputs, case=(m, args.window, args.pending, args.servers)) for m in modes}
        summary = dict(result="PASS", n=args.pairs, modes=groups, flags={m: g["flags"] for m, g in groups.items()})
    else:
        summary = analyze(*inputs)
    (args.folder/"report.json").write_text(json.dumps(summary, indent=2)+"\n")
    print(summary["result"], "Scored pairs:", summary["n"], "Investigate:", summary["flags"])
