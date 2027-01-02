#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Full A, full B and the older restart control, with every order represented."""
import argparse
from collections import defaultdict
import importlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

pair = importlib.import_module("pair-report")
bench = pair.bench
HERE = Path(__file__).resolve().parent
ORDER = ("BAL", "ABL", "BAL", "LAB", "LBA", "ALB", "BLA")
LABEL = {"A": "native-A", "B": "native-B", "L": "legacy-lite"}
LOAD = dict(repeat=1, samples=200, changes=100, large=100000, duration=2., period=.2,
            idle=1., bulk=3, host_clock=True)
DIGEST = "341aacac661ccb210720bedaa9ead5d668fe5ea41a73532fc147c71e34040df1"


def run(root, paths):
    if os.name != "nt" and [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise RuntimeError("start in a dedicated loopback-only netns")
    if os.environ.get("GOMAXPROCS") != "16":
        raise RuntimeError("expected GOMAXPROCS=16")
    root.mkdir()
    with (root/"codes.txt").open("x", encoding="ascii") as log:
        for trial, order in enumerate(ORDER):
            command = [sys.executable, "-u", str(HERE/"benchmark.py"), "--host-clock",
                       "--output", str(root), "--start", str(trial), "--repeat", "1"]
            for k in order:
                command.extend(["--binary", f"{LABEL[k]}={paths[k]}"])
            code = subprocess.run(command, check=False).returncode
            # Preserve an observed failure, never retry a request or a trial.
            print(trial, order, code, file=log, flush=True)
            if code not in (0, 1) or not all((root/f"{LABEL[k]}-{trial}.json").is_file() for k in order):
                raise RuntimeError(f"incomplete trial {trial}")


def review(t, key, name):
    u = t["updates"]
    r = bench.row(t, name)
    assert len(t["audit"]) == 103 and u["changes"] == 100 and len(u["background"]) > 0
    assert u["backgroundErrors"] == sum(x[2] not in ("A", "B") for x in u["background"])
    assert [s["when"] for s in u["transfers"]] == [0, 25, 50, 75]
    assert u["savedTransfers"] == sum(x["ok"] for x in u["transfers"])
    for h in u["transfers"]:
        assert 0 <= h["bytes"] <= 16 * pair.MIB
        assert h["ok"] is (h["bytes"] == 16 * pair.MIB and h["sha256"] == DIGEST)
    for p in (t["before"], t["after"]):
        assert p["bulk"]["bytesEach"] == 16 * pair.MIB and p["bulk"]["sha256"] == DIGEST
        assert len(p["bulk"]["rawMs"]) == 3
    if key == "L":
        assert t["version"].splitlines()[0] == "sing-box version 1.13.21-obhod.5"
        assert all("ackMs" not in x and x["startMs"] <= x["decisionMs"] for x in t["audit"])
        assert len({x["pid"] for x in t["audit"]}) > 1
    else:
        version = json.loads(t["version"])
        assert version["version"] == ("0.1.2-experimental" if key == "A" else "0.2.0-experimental")
        assert version["arch"] == "amd64" and version["ipc"] == 1
        if t["result"] == t["continuity"] == "PASS":
            r = pair.numbers(t, name)
    return r


def report(root, paths):
    binaries = {k: bench.digest(v) for k, v in paths.items()}
    assert len(set(binaries.values())) == 3
    current, stats, records = None, defaultdict(list), []
    previous = ""
    codes = (root/"codes.txt").read_text().splitlines()
    assert len(codes) == len(ORDER)
    assert {x.name for x in root.glob("*.json") if x.name != "report.json"} == {
        f"{label}-{i}.json" for label in LABEL.values() for i in range(len(ORDER))}
    for i, order in enumerate(ORDER):
        clean = True
        for k in order:
            p = root/f"{LABEL[k]}-{i}.json"
            t = json.loads(p.read_bytes())
            assert t["trial"] == i and t["profile"] == LABEL[k] and t["options"] == dict(LOAD, start=i)
            assert t["startedUtc"] > previous and t["elapsedMs"] > 0 and t["perfElapsedMs"] > 0
            previous = t["startedUtc"]
            assert t["sha256"] == binaries[k] and t["size"] == paths[k].stat().st_size
            assert t["harness"] == bench.digest(HERE/"benchmark.py")
            assert t["benchstats"] == bench.digest(HERE/"benchstats.py")
            assert t["hostClock"] == ("QueryPerformanceCounter" if t["platform"].startswith("Windows")
                                      else "CLOCK_MONOTONIC_RAW")
            shared = {x: t[x] for x in ("platform", "cpuCount", "python", "hostClock", *bench.FIELDS)}
            assert current is None or current == shared
            current = shared
            metrics = review(t, k, p.name)
            outcome = {x: t[x] for x in ("result", "firstRoute", "continuity", "restartChecks")}
            clean &= t["result"] == "PASS" and (k == "L" or t["continuity"] == "PASS")
            records.append(dict(file=p.name, sha256=bench.digest(p), engine=k, trial=i, started=previous,
                                outcome=outcome, firstErrors=t["early"], metrics=metrics))
            if i:
                stats[k].append(metrics)
        assert codes[i] == f"{i} {order} {int(not clean)}"
    checks = {}
    for k in LABEL:
        assert len(stats[k]) == 6
        samples = [r["outcome"] for r in records if r["engine"] == k]
        checks[k] = {name: "FAIL" if any(s[name] == "FAIL" for s in samples) else samples[0][name]
                     for name in samples[0]}
    summary = {}
    for k, series in stats.items():
        # Keep every trial. Do not turn missing observations into zeros or
        # publish a latency for only the successful subset.
        common = sorted(set.intersection(*({n for n, v in r.items() if v is not None} for r in series)))
        summary[k] = bench.reduce_rows([{n: row[n] for n in common} for row in series])
    return dict(order=ORDER, load=LOAD, warmup=0, fixtures=current, binaries=binaries, checks=checks,
                result="FAIL" if any("FAIL" in d.values() for d in checks.values()) else "PASS",
                metrics=summary, records=records)


def main():
    if not __debug__:
        raise RuntimeError("enable assertions")
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("root", "a", "b", "legacy"):
        p.add_argument(arg, type=Path)
    p.add_argument("--run", action="store_true", help="launch the trials first")
    args = p.parse_args()
    paths = {"A": args.a, "B": args.b, "L": args.legacy}
    if args.run:
        run(args.root, paths)
    data = report(args.root, paths)
    print(json.dumps(data["checks"]))
    if args.run:
        with (args.root/"report.json").open("x", encoding="utf-8") as out:
            json.dump(data, out, allow_nan=False, indent=2)
            out.write("\n")
    elif json.loads((args.root/"report.json").read_bytes()) != json.loads(json.dumps(data, allow_nan=False)):
        raise ValueError("summary differs from raw trials")
    if data["result"] == "FAIL":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
