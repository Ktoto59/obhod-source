#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify the endpoint experiment and compare paired resolver costs across both orders."""
import argparse
from functools import partial
from hashlib import sha256
import importlib
import itertools
import json
from pathlib import Path
from statistics import median
import sys

if not __debug__:
    raise RuntimeError("enable assertions")
HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]/"obhod-core"/"scripts"))
tcp = importlib.import_module("tcp-cost-report")
ENDPOINTS = ("ip", "udp", "https")
PHASES = ("keep", "replace")
ORDERS = list(itertools.permutations(ENDPOINTS))


def summary(series):
    return dict(median=median(series), low=min(series), high=max(series), n=len(series))


def check(path, digest, pilot, i, reverse, *, endpoint):
    trial = tcp.check(path, digest, pilot, i, reverse, connections=80, transport="https", only=None)
    rows = [json.loads(x) for x in path.read_bytes().splitlines()]
    samples = {x["phase"]: x for x in rows if x["event"] == "sample"}
    meta, = [x for x in rows if x["event"] == "bootstrap"]
    assert meta["source"] == sha256(HERE.with_name("native-bootstrap-lab.py").read_bytes()).hexdigest()
    assert meta["endpoint"] == endpoint
    start, = [x for x in rows if x["event"] == "start"]
    assert start["cpus"] == [4, 5]
    model, = [x for x in rows if x["event"] == "model"]
    assert meta["seq"] < model["seq"]
    answers = [x for x in rows if x["event"] == "answers"]
    assert [x["mode"] for x in answers] == ["hold"] + model["stages"]
    answered, = [x for x in rows if x["event"] == "answered"]
    assert answered["seq"] > samples["idle"]["seq"]
    current = dict(udp=0, https=0)
    total = samples["idle"]["totals"]["tcp"]
    if endpoint != "ip":
        assert samples["idle"]["probes"] == samples["idle"]["attempts"]
        current[endpoint] = total + samples["idle"]["probes"]
    assert all(type(v) is int for v in answered["counts"].values())
    assert answered["counts"] == current
    previous = dict(udp=0, https=0)
    for x in answers:
        mode = x["mode"]
        u = rows[x["seq"]-2]
        assert u["event"] == "usage" and u["mode"] == mode
        delta = dict(udp=0, https=0)
        if mode == "replace" and endpoint != "ip":
            delta[endpoint] = (4 if pilot else 12)*40
        assert x["delta"] == delta and x["before"].keys() == x["after"].keys() == delta.keys()
        for k, num in delta.items():
            lo, hi = x["before"][k], x["after"][k]
            assert type(lo) is type(hi) is type(x["delta"][k]) is int
            assert previous[k] <= lo <= hi <= current[k] and hi-lo == num
        previous = x["after"]
        trial["points"][mode]["questions"] = sum(delta.values())
    assert previous == current
    trial.update(source=meta["source"], counts=current, endpoint=endpoint, ended=rows[-1]["utc"])
    return trial


def one(folder, a, b, *, pilot, reverse):
    reports = {}
    for endpoint in ENDPOINTS:
        hook = partial(check, endpoint=endpoint)
        reports[endpoint] = tcp.analyze(folder/endpoint, a, b, pilot, reverse, hook,
                                        {"cpuUs", "p95", "rssKiB", "totalAlloc", "heap"})
    previous, inputs = "", None
    for i in range(1 if pilot else 7):
        levels = ORDERS[(i-1) % 6]
        if reverse:
            levels = levels[::-1]
        for label in levels:
            for side in ("BA" if bool(i % 2) == reverse else "AB"):
                trial = reports[label]["trials"][f"{side}-{i}"]
                assert previous < trial["utc"] < trial["ended"]
                assert inputs is None or inputs == trial["inputs"]
                previous, inputs = trial["ended"], trial["inputs"]
    return reports


def compare(runs):
    first = runs[0]["ip"]["trials"]["A-0"]["inputs"]
    seen = set()
    for run in runs:
        for report in run.values():
            for trial in report["trials"].values():
                assert trial["inputs"] == first and trial["digest"] not in seen
                seen.add(trial["digest"])
    assert len(seen) == 84
    table = []
    for side, mode in itertools.product("AB", PHASES):
        def values(name, field):
            return [x[name]["trials"][f"{side}-{i}"]["points"][mode][field]
                    for x in runs for i in range(1, 7)]
        for name in ENDPOINTS:
            fields = ["cpuUsPerBlock", "lag95", "p95", "seconds", "rateMbps", "totalAlloc", "gc",
                      "questions", "rssKiB", "heap", "goroutines", "fd", "early", "minLag"]
            if mode == "replace":
                fields.append("open95")
            data = {f: summary(values(name, f)) for f in fields}
            table.append(dict(side=side, mode=mode, endpoint=name, values=data))
            for control in (["ip", "udp"] if name == "https" else ["ip"] if name == "udp" else []):
                a, b = (values(v, "cpuUsPerBlock") for v in (control, name))
                gaps = [q-p for p, q in zip(a, b, strict=True)]
                table[-1]["vs_"+control] = dict(cpuUs=summary(gaps), higher=sum(v > 0 for v in gaps),
                        ratio=summary([q/p for p, q in zip(a, b, strict=True)]),
                        first=summary(gaps[:6]), reverse=summary(gaps[6:]))
    return table


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for k in ("a", "b", "output", "first"):
        cli.add_argument(k, type=Path)
    cli.add_argument("--second", type=Path)
    cli.add_argument("--pilot", action="store_true")
    cli.add_argument("--check", action="store_true")
    args = cli.parse_args()
    assert args.pilot == (args.second is None)
    blocks = [one(args.first, args.a, args.b, pilot=args.pilot, reverse=False)]
    if args.second:
        blocks.append(one(args.second, args.a, args.b, pilot=False, reverse=True))
    table = compare(blocks) if args.second else []
    data = dict(blocks=blocks, table=table, sha256=sha256(HERE.read_bytes()).hexdigest())
    body = (json.dumps(data, indent=1, allow_nan=False)+"\n").encode()
    if args.check:
        assert body == args.output.read_bytes()
    else:
        with args.output.open("xb") as f:
            f.write(body)
    for group in blocks:
        for method, report in group.items():
            print(method, report["result"], report["pairs"], report["investigate"])
