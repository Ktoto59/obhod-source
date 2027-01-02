#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check both receiver logs, recompute fixture hashes, and compare paired guest trials offline."""
import argparse
import hashlib
import importlib
import json
import math
from pathlib import Path
from statistics import median
import tempfile

import vmguard

bench = importlib.import_module("vm-bench")


def expect(condition, why):
    if not condition:
        raise ValueError(why)


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as inp:
        for chunk in iter(lambda: inp.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def summarize(seq):
    return {"n": len(seq), "min": min(seq), "median": median(seq), "max": max(seq)}


def compare(a, b):
    expect(len(a) == len(b) and len(a) > 0, "unpaired measurements")
    pairs = list(zip(a, b))
    change = (median(b) / median(a) - 1) * 100 if median(a) > 0 else None
    delta = [y - x for x, y in pairs]
    return {"reference": summarize(a), "candidate": summarize(b), "changePct": change,
            "pairedDelta": summarize(delta), "deltas": delta,
            "pairedPct": summarize([(y / x - 1) * 100 for x, y in pairs]) if min(a) > 0 else None}


def sources(args):
    hashes = {"obhod-core-A": sha(args.baseline), "sing-box": sha(args.stable), "vmbench": sha(args.guest)}
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        directory = root / "fixtures"
        directory.mkdir()
        lists = bench.Fixtures(root).write(directory, "10.12.0.2")
        hashes.update({p.relative_to(root).as_posix(): sha(p) for p in directory.iterdir()})
    return hashes, lists


def packages_for(args):
    expected = {}
    arch = {"mipsle": "mipsel_24kc", "arm64": "aarch64_generic", "amd64": "x86_64"}[args.arch]
    catalog = json.loads((args.packages / "packages.json").read_bytes())
    for row in catalog:
        if not row["filename"].endswith(".apk"):
            continue
        if row["profile"] != "client":
            if row["arch"] != arch or row["profile"] != args.profile:
                continue
            expect(row["sha256"] == sha(args.candidate), "core in package catalog")
        path = args.packages / row["filename"]
        expect(path.resolve().is_relative_to(args.packages.resolve()) and path.name not in expected,
               "package catalog path")
        expected[path.name] = sha(path)
        expect(row["packageSHA256"] == expected[path.name], "package catalog hash")
    expect(len(expected) == 3, "guest package set")
    return expected


def peak_span(pts, peak):
    # Longest observed span, not an estimate of time above the threshold.
    # Separate stages, processes, missing readings and gaps of >=1.5 ticks.
    longest = 0
    for p in pts:
        first = last = pid = None
        for x in p["Samples"]:
            if x["PID"] <= 0 or x["RSS"] < .95 * peak:
                first = None
                continue
            if first is None or x["PID"] != pid or x["Us"] - last >= 375000:
                first = x["Us"]
            last, pid = x["Us"], x["PID"]
            longest = max(longest, last - first)
    return longest


def outcome(trial, pair):
    """Recompute correctness before comparing anything. Keep failed warm-ups too."""
    expect('received' in trial and all('ProcessExit' in p for p in trial["points"]), "old trial format")
    check = bench.check_trial(trial)
    expect(all(trial[k] == v for k, v in check.items()), "inconsistent application result")
    bad = []
    for point, label in zip(trial["points"], "ABAA", strict=True):
        expected = label + "A" * 8
        if point["Exits"] != expected or point["Early"]:
            bad.append(dict(stage=point["Stage"], expected=expected, observed=point["Exits"],
                            early=point["Early"], decisionUs=point["DecisionUs"]))
    return dict(engine=trial["engine"], pair=pair, result="PASS" if set(check.values()) == {"PASS"} else "FAIL",
                errors=bad, checks=check["checks"], probes=len(trial["probesMs"]), accepts=trial["accepts"])


def metrics(trial, sampled):
    pts = trial['points']
    engine = trial["engine"]
    # Native uses one process for four stages. Stable has a new PID at each stage.
    children = pts if engine == 'stable' else pts[-1:]
    ticks = sum(p["CPUUserTicks"] + p["CPUSystemTicks"] for p in children)
    expect(ticks >= 0 and (engine == "stable" or all(
        x[k] <= y[k] for k in ("CPUUserTicks", "CPUSystemTicks") for x, y in zip(pts, pts[1:]))),
        "counter reset")
    stats = dict(coldUs=pts[0]['DecisionUs'], applyUs=median(p['DecisionUs'] for p in pts[1:]),
                 largeUs=pts[1]['DecisionUs'], replaceUs=pts[2]['DecisionUs'], smallUs=pts[3]['DecisionUs'],
                 cpuTicks=ticks, peakKiB=max(p['HighWaterKiB'] for p in pts),
                 maxRSSKiB=max(p['RSSKiB'] for p in pts), endRSSKiB=pts[-1]['RSSKiB'],
                 minAvailableKiB=min(p['AvailableKiB'] for p in pts), maxFD=max(p['FDs'] for p in pts),
                 observerPeakKiB=max(p['ObserverPeakKiB'] for p in pts))
    if engine != "stable":
        stats.update(ackUs=median(p['AcknowledgedUs'] for p in pts[1:]),
                     applyClientUs=sum(p["ApplyClientCPUUs"] for p in pts[1:]))
    for key in ("PSSKiB", "AnonymousKiB", "FileKiB", "SwapKiB"):
        samples = [p[key] for p in pts]
        if min(samples) >= 0:
            stats['max' + key] = max(samples)
    for stage in ("Before", "Settled"):
        for key in ("Available", "Free", "Slab", "Cached", "Dirty", "Sockets", "TCPPages", "UDPPages"):
            samples = [p[stage][key] for p in pts]
            if min(samples) >= 0:
                stats[stage + key] = min(samples) if key in ("Available", "Free") else max(samples)
    for name in ("dnsmasq", "netifd", "procd", "rpcd", "ubusd", "uhttpd", "ucode", "obhod", "guest", "vmbench"):
        stats["peak_" + name + "_KiB"] = max(p["ResidentKiB"][name] for p in pts)
    gaps = []
    observed = []
    for p in pts:
        series = p['Samples'] or []
        expect(bool(series) == sampled and p['ObserverCPUUs'] >= 0 and
               sum(x['CostUs'] for x in series) == p['ObserverWallUs'], 'guest sampler accounting')
        if not sampled:
            expect(p['ObserverCPUUs'] == 0, 'sampler enabled in control')
        last = 0
        for x in series:
            expect(x['Us'] > last and min(x['CostUs'], x['Available'], x['Self']) > 0, 'guest sample')
            gaps.append(x['Us'] - last)
            last = x['Us']
            observed.append(x)
    if sampled:
        rss = [x['RSS'] for x in observed if x['RSS'] > 0]
        expect(rss, 'missing application RSS observations')
        # Sample counts only. No interpolation through missed intervals.
        peak = max(rss)
        stats.update(samples=len(observed), sampledPeakKiB=peak, missingRSS=len(observed)-len(rss),
                     nearPeakPoints=sum(x >= .95 * peak for x in rss), peakSpanUs=peak_span(pts, peak),
                     longIntervals=sum(gap >= 375000 for gap in gaps),
                     sampledMinAvailableKiB=min(x['Available'] for x in observed),
                     sampledPeakCachedKiB=max(x['Cached'] for x in observed),
                     sampledPeakSlabKiB=max(x['Slab'] for x in observed),
                     maxIntervalUs=max(gaps), medianIntervalUs=median(gaps),
                     costUs=median(x["CostUs"] for x in observed),
                     observerCPUUs=sum(p["ObserverCPUUs"] for p in pts))
    expect(all(math.isfinite(v) and v >= 0 for v in stats.values()), "invalid metric")
    return stats


def read(path, args, hashes, lists, sampled):
    data = json.loads(path.read_bytes())
    arch = args.arch
    expect(data["arch"] == arch and data["profile"] == args.profile and data["version"] == "25.12.6"
           and data["ramMiB"] == (128 if arch == "mipsle" else 192) and data["sample"] is sampled,
           "wrong VM profile")
    expect(data["hashes"] == hashes and data["lists"] == lists and
           data["binary"] == sha(args.candidate) != hashes["obhod-core-A"], "wrong inputs")
    expect(data["restored"] is True and
           data['boots'] == [f'vm-{arch}-25.12.6-1.log'], "incomplete guest")
    expect([r["boot"] for r in data['clocks']] == data['boots'], "guest clock records")
    for row in data["clocks"]:
        expect(row["accelerator"] == ("kvm" if arch == "amd64" else "tcg"), "wrong accelerator")
        vmguard.check_clock(row, arch)
        if arch != 'amd64':
            vmguard.check_startup(row)
    expect(data['pairs'] == args.pairs and data['reverse'] is args.reverse and data['control'] == 'both',
           "unexpected pairing")
    order = []
    for i in range(args.pairs + 1):
        trio = ["baseline", "native"]
        if bool(i % 2) == args.reverse:
            trio.reverse()
        trio.insert(0 if i % 2 else 2, "stable")
        order.extend(trio)
    expect(data['order'] == [row["engine"] for row in data["trials"]] == order,
           "unexpected order or missing trials")
    results = [outcome(trial, i // 3) for i, trial in enumerate(data["trials"])]
    status = {engine: "PASS" for engine in order}
    for row in results:
        if row["result"] != "PASS":
            status[row["engine"]] = "FAIL"
    expected = "FAIL" if "FAIL" in status.values() else "PASS"
    expect(data["byEngine"] == status and data["result"] == expected, "inconsistent guest result")
    table = {s: [] for s in order}
    for item in data['trials']:
        table[item["engine"]].append(metrics(item, sampled))
    return table, data["packages"], dict(result=expected, byEngine=status, outcomes=results)

def comparison(ref, new, review=False):
    # Verify the warm-up too. Only score subsequent pairs. Unavailable kernel
    # fields are omitted, never replaced by zero.
    fields = set.intersection(*(set(t) for t in ref + new))
    result = {k: compare([r[k] for r in ref[1:]], [r[k] for r in new[1:]]) for k in sorted(fields)}
    flags = []
    if review:
        for key in ('cpuTicks', 'peakKiB', 'maxPSSKiB', 'endRSSKiB', 'maxRSSKiB', 'applyUs',
                    'ackUs', 'largeUs', 'replaceUs', 'smallUs', 'coldUs', 'minAvailableKiB',
                    'sampledMinAvailableKiB', 'sampledPeakKiB', 'applyClientUs'):
            if key in result and (delta := result[key]['changePct']) is not None:
                if (-delta if 'Available' in key else delta) > 5:
                    flags.append(key)
    return {"metrics": result, "investigate": flags}


def run(args):
    expect(args.pairs >= 1, "no scored trials")
    hashes, lists = sources(args)
    sampled, packages, measured = read(args.sampled, args, hashes, lists, True)
    plain, control_packages, direct = read(args.plain, args, hashes, lists, False)
    expect(packages == control_packages == packages_for(args), 'packages differ')
    # Never score a subset of trials for a failed engine. Preserve every
    # observation, but suppress all comparisons involving this engine.
    status = {k: "PASS" if direct["byEngine"][k] == measured["byEngine"][k] == "PASS" else "FAIL"
              for k in plain}

    def score(ref, new, ref_table, new_table, review=False):
        if status[ref] != "PASS" or status[new] != "PASS":
            return dict(result="FAIL", investigate=[], metrics={})
        return dict(result="PASS", **comparison(ref_table[ref], new_table[new], review))

    return dict(result="FAIL" if "FAIL" in status.values() else "PASS", byEngine=status,
                outcomes=dict(plain=direct, sampled=measured),
                pairs=args.pairs, reverse=args.reverse, arch=args.arch, profile=args.profile,
                candidate=sha(args.candidate), hashes=hashes, lists=lists, packages=packages,
                reports=dict(plain=sha(args.plain), sampled=sha(args.sampled)),
                raw=dict(plain=plain, sampled=sampled),
                native=score('baseline', 'native', plain, plain, True),
                legacy=score('stable', 'native', plain, plain),
                sampledNative=score('baseline', 'native', sampled, sampled, True),
                sampledLegacy=score('stable', 'native', sampled, sampled),
                observer={s: score(s, s, plain, sampled) for s in plain})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('plain', 'sampled', 'baseline', 'candidate', 'stable', 'guest', 'packages', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--arch', required=True, choices=['amd64', 'arm64', 'mipsle'])
    parser.add_argument('--profile', required=True, choices=['full', 'router'])
    parser.add_argument('--pairs', type=int, default=6)
    parser.add_argument('--reverse', action='store_true')
    args = parser.parse_args()
    result = run(args)
    with args.output.open('x', encoding='utf-8') as out:
        json.dump(result, out, indent=2, allow_nan=False)
        out.write("\n")
    print(result['result'], args.arch, args.profile, args.pairs,
          'Investigate', result['native']['investigate'], result['sampledNative']['investigate'])
    if result["result"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
