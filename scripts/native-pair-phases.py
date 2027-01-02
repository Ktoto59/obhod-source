#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Account for disjoint phases of ordinary, unprofiled native trials."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from math import isclose
from pathlib import Path
import runpy
from statistics import median

VERIFY = runpy.run_path(str(Path(__file__).with_name("native-verify-kit.py")))
END = ("idle", "before", "large", "large2", "preChanges", "held", "drained", "after", "idleEnd")
TOTAL = ("cpuMs", "allocationBytes", "mallocs", "gc", "pauseNs")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def counters(row):
    go = row["go"]
    return dict(cpuMs=1000*row["cpuAll"], allocationBytes=go["totalAlloc"],
                mallocs=go["mallocs"], gc=go["gc"], pauseNs=go["pauseNs"])


def account(data):
    rows = data["samples"]
    totals = counters(rows[-1])
    prior = dict.fromkeys(TOTAL, 0)
    phases = {}
    first_peak = {}
    for row in rows:
        current = counters(row)
        require(all(prior[k] <= current[k] for k in TOTAL), row["tag"])
        if row["tag"] not in END:
            continue
        phase = {k: current[k]-prior[k] for k in TOTAL}
        for k in ("cpuMs", "allocationBytes"):
            require(totals[k] > 0, k)
            phase[k+"SharePct"] = 100*phase[k]/totals[k]
        for k in ("rss", "Pss", "workingSet", "privateBytes"):
            if k in row:
                require(type(row[k]) is int and row[k] > 0, k)
                phase[k] = row[k]
        phase["heap"] = row["go"]["heap"]
        phases[row["tag"]] = phase
        prior = current
    require(tuple(phases) == END, "sample order")
    for k in TOTAL:
        require(isclose(sum(p[k] for p in phases.values()), totals[k], abs_tol=1e-7), k)

    # Use every sample, including the ten intermediate configuration changes.
    # Process peak is a high water mark. Private Bytes is an instantaneous level.
    resident = "rss" if "rss" in rows[0] else "workingSet"
    peaks = {"peak": [max(r["peak"], r[resident]) for r in rows]}
    require(max(peaks["peak"]) == data["peak"], "wrong resident peak")
    if resident == "workingSet":
        peaks["privateBytes"] = [r["privateBytes"] for r in rows]
    for k, series in peaks.items():
        first_peak[k] = rows[series.index(max(series))]["tag"]
    return dict(phases=phases, total=totals, firstPeak=first_peak)


def observe(directory, key, raw, reverse):
    trials = []
    paths = set(directory.glob("native-*.json"))
    for i in range(7):
        for side in ("AB" if (i % 2) != reverse else "BA"):
            path = directory / f"native-{side}-{i}.json"
            require(path in paths, str(path))
            paths.remove(path)
            digest = sha256(path.read_bytes()).hexdigest()
            VERIFY["check_trial"](path, key, side, i, raw)
            data = VERIFY["read"](path)
            require(sha256(path.read_bytes()).hexdigest() == digest, "trial changed during read")
            trials.append(dict(trial=i, side=side, reverse=reverse, utc=data["startedUtc"],
                               source=digest, binary=data["sha256"],
                               host=[data[k] for k in ("platform", "cpuCount", "python", "harness")],
                               **account(data)))
    require(not paths, "unexpected trials")
    return trials


def span(seq):
    return dict(median=median(seq), low=min(seq), high=max(seq))


def compare(trials):
    require(len(trials) == 28 and all(a["utc"] < b["utc"] for a, b in zip(trials, trials[1:])),
            "need two complete blocks in chronological order")
    require(all(t["host"] == trials[0]["host"] for t in trials), "mixed hosts or harnesses")
    pairs = []
    for i in range(0, len(trials), 2):
        a, b = sorted(trials[i:i+2], key=lambda t: t["side"])
        require((a["side"], b["side"]) == ("A", "B") and
                a["trial"] == b["trial"] == i // 2 % 7 and a["reverse"] == b["reverse"] == (i >= 14),
                "unpaired observations")
        if a["trial"]:
            pairs.append((a,b))

    def paired(rows):
        require(all(r.keys() == rows[0][0].keys() for pair in rows for r in pair), "different metrics")
        result = {}
        for k in rows[0][0]:
            result[k] = {side: span([pair[j][k] for pair in rows]) for j, side in enumerate("AB")}
            result[k]["pairedDelta"] = span([b[k]-a[k] for a, b in rows])
        return result

    peaks = {}
    for metric in trials[0]["firstPeak"]:
        peaks[metric] = {side: Counter(pair[j]["firstPeak"][metric] for pair in pairs)
                         for j, side in enumerate("AB")}
    phases = {p: paired([(a["phases"][p], b["phases"][p]) for a, b in pairs]) for p in END}
    return dict(n=len(pairs), peakCounts=peaks, phases=phases,
                total=paired([(a["total"], b["total"]) for a, b in pairs]))


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("key", choices=sorted(VERIFY["REFERENCE"]))
    ap.add_argument("ba", type=Path)
    ap.add_argument("ab", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--host-clock", action="store_true")
    a = ap.parse_args()
    require(not a.host_clock or a.key.endswith("/linux-amd64"), "RAW is Linux-only")
    trials = observe(a.ba, a.key, a.host_clock, False) + observe(a.ab, a.key, a.host_clock, True)
    summary = compare(trials)
    payload = dict(key=a.key, raw=a.host_clock, trials=trials, **summary)
    with a.output.open("x", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, allow_nan=False)
        f.write("\n")
    print(a.key, summary["n"], summary["peakCounts"])


if __name__ == "__main__":
    main()
