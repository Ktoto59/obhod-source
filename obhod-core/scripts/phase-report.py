#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Summarize diagnostic Go checkpoints without mixing them into ordinary timings."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess

TAGS = ["before", "large2", "small", "change40", "change60", "held", "idleEnd"]
BULK = "341aacac661ccb210720bedaa9ead5d668fe5ea41a73532fc147c71e34040df1"


def one(path, digest):
    raw = (path/"phase.json").read_bytes()
    doc = json.loads(raw)
    assert doc["result"] == "PASS" and doc["diagnostic"] and doc["sha256"] == digest
    assert not doc["early"] and len(doc["probeTimesMs"]) == 50
    assert [r["exit"] for r in doc["audit"]] == list("BAA"+"BA"*50)
    assert [r["generation"] for r in doc["audit"]] == list(range(2, 105))
    assert len({s["pid"] for s in doc["samples"]+doc["audit"]}) == 1
    assert doc["updates"]["transfers"] == [
        dict(when=n, ok=True, bytes=16 << 20, sha256=BULK) for n in (0, 25, 50, 75)]
    assert doc["updates"]["backgroundErrors"] == 0 and doc["updates"]["savedTransfers"] == 4
    assert doc["before"]["deliveryResult"] == doc["after"]["deliveryResult"] == "PASS"
    profiles = path/"profiles"
    events = (profiles/"runtime.jsonl").read_bytes()
    series = [json.loads(r) for r in events.splitlines()]
    assert len(series) == doc["readings"] and series[-1]["checkpoint"] == -1
    marks = [s for s in series if s["checkpoint"] > 0]
    assert [s["checkpoint"] for s in marks] == list(range(1, 8))
    assert [doc["checkpoints"][tag] for tag in TAGS] == marks
    assert all(a["elapsedMs"] <= b["elapsedMs"] for a, b in zip(series, series[1:]))
    files = ["cpu.pprof"] + [f"{n}-{kind}.pprof" for n in range(1, 8)
                             for kind in ("heap", "goroutine", "block", "threadcreate")]
    hashes = {}
    for name in files:
        data = (profiles/name).read_bytes()
        assert data.startswith(b"\x1f\x8b")
        hashes[name] = sha256(data).hexdigest()
    points = {}
    for sample in doc["samples"]:
        if "checkpoint" not in sample:
            continue
        tag = sample["tag"]
        r = marks[sample["checkpoint"]-1]
        assert doc["checkpoints"][tag] == r and tag not in points
        points[tag] = dict(r, sysMinusReleased=r["sys"]-r["heapReleased"],
                           idleNotReleased=r["heapIdle"]-r["heapReleased"],
                           resident=sample.get("workingSet",sample.get("rss")),
                           descriptors=sample.get("handles",sample.get("fd")),
                           captureMs=sample["captureMs"], old=sample["oldFlows"],
                           retained=sample["go"]["oldGenerations"])
        if "privateBytes" in sample:
            points[tag]["privateBytes"] = sample["privateBytes"]
    assert list(points) == TAGS and points["held"]["old"] >= 4 and points["held"]["retained"] >= 4
    assert points["idleEnd"]["old"] == points["idleEnd"]["retained"] == 0
    total = sum(s["captureMs"] for s in points.values())
    return dict(digest=sha256(raw).hexdigest(), inputs=[doc["options"],doc["platform"],
                [doc[k]["sha256"] for k in ("small","large","large2","small2")]],
                runtime=sha256(events).hexdigest(), profiles=hashes, start=doc["startedUtc"],
                points=points, capturedMs=total, peak=doc["peak"], readings=len(series))


def summarize(rows):
    previous, inputs = 0, None
    for row in rows.values():
        assert row["start"] > previous and (inputs is None or inputs == row["inputs"])
        previous, inputs = row["start"], row["inputs"]
    def span(a):
        return dict(min=min(a), median=median(a), max=max(a))
    def stats(series):
        return {k:span([s[k] for s in series]) for k,v in series[0].items() if isinstance(v,(float,int))}
    result = {}
    for label in "AB":
        trials = [rows[f"{label}-{i}"] for i in range(1, 7)]
        result[label] = stats(trials)
        result[label]["phases"] = {tag:stats([t["points"][tag] for t in trials]) for tag in TAGS}
    return result


def profiles(root, out, side, binary):
    # Each total covers six runs. In-use samples may refer to the last GC.
    jobs = {"cpu": ("cpu", "cpu"), "block": ("7-block", "delay"), "goroutines": ("7-goroutine", "goroutine"),
            "threads": ("7-threadcreate", "threadcreate")}
    for n, tag in enumerate(TAGS, 1):
        for index in ("alloc_space","inuse_space"):
            jobs[tag+"-"+index] = (f"{n}-heap", index)
    for name, (base, index) in jobs.items():
        sources = [root/f"{side}-{i}"/"profiles"/(base+".pprof") for i in range(1, 7)]
        command = ["go","tool","pprof","-top","-nodecount=40","-symbolize=local","-sample_index="+index]
        if name == "cpu":
            command.append("-cum")
        with (out/f"{side}-{name}.txt").open("xb") as stream:
            subprocess.run([*command, binary, *sources], stdout=stream, check=True, timeout=60)


def main():
    if not __debug__:
        raise RuntimeError("assertions are required")
    parser = ArgumentParser(description=__doc__)
    for key in ("root","a","b","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--pprof",action="store_true")
    args = parser.parse_args()
    files = dict(A=args.a,B=args.b)
    digests = {k:sha256(p.read_bytes()).hexdigest() for k,p in files.items()}
    assert digests["A"] != digests["B"]
    rows = {}
    for i in range(7):
        for side in ("AB" if i%2 else "BA"):
            key = f"{side}-{i}"
            rows[key] = one(args.root/key,digests[side])
    assert {f.parent.name for f in args.root.glob("*/phase.json")} == set(rows)
    data = dict(sha256=digests, summary=summarize(rows), trials=rows)
    args.output.mkdir()
    if args.pprof:
        for side, file in files.items():
            profiles(args.root, args.output, side, file)
    (args.output/"summary.json").write_text(json.dumps(data, indent=2, allow_nan=False)+"\n",encoding="utf-8")
    print("PASS",len(rows),"diagnostic trials")


if __name__ == "__main__":
    main()
