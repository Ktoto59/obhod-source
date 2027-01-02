# SPDX-License-Identifier: Apache-2.0
"""Shared evidence checks for the two mixed-load TUN experiments."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from statistics import median


def records(path, digest, pilot, script, totals):
    raw = path.read_bytes()
    rows = [json.loads(line) for line in raw.splitlines()]

    def select(event):
        return [r for r in rows if r["event"] == event]

    assert [r["seq"] for r in rows] == list(range(1, len(rows)+1))
    assert all(a["elapsed"] <= b["elapsed"] for a, b in zip(rows, rows[1:]))
    start, = select("start")
    model, = select("model")
    files, = select("lists")
    assert start["sha256"] == digest and start["pilot"] is pilot and start["limit"] == 192 << 20
    assert len(files["sha256"]) == 9 and start["gomaxprocs"] == "2" and len(start["cpus"]) == 2
    for name, expected in ((script, model["script"]), ("burst-lab.py", start["harness"])):
        assert sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() == expected
    assert rows[-1]["event"] == "result" and rows[-1]["result"] == "PASS" and rows[-1]["totals"] == totals
    assert rows[-2]["event"] == "exit" and rows[-2]["code"] == 0 and rows[-2]["routesRestored"]
    assert [r["to"] for r in select("apply")] == list(range(1, totals["applied"]+1))
    assert len(select("connect")) == totals["tcp"]
    rev = 0
    for r in rows:
        if r["event"] == "apply":
            rev += 1
            assert r["result"] == "applied" and r["active"] == f"r{rev}" and r["generation"] == rev+1
            # The first new flow must agree with the receiver, with no second attempt.
            assert rows[r["seq"]]["event"] == "connect"
        elif r["event"] == "connect":
            assert r["revision"] == rev and [r["actual"]] == [r["expected"]] == r["receiver"] == ["AB"[rev%2]]
        elif r["event"] == "sample":
            assert r["pid"] == start["pid"] and r["started"] == start["started"]
            assert r["active"] == f"r{rev}" and r["revision"] == rev
        if r["event"] in ("sample", "exit"):
            events = r["cgroup"]["events"]
            assert events["oom"] == events["oom_kill"] == 0
    links = select("interface")
    for s, link in zip(select("sample"), links, strict=True):
        assert link["index"] == start["index"] and link["seq"] == s["seq"]+1 and link["phase"] == s["phase"]
    for direction in ("rx", "tx"):
        for counter in ("bytes", "packets", "dropped", "errors"):
            key = direction+"_"+counter
            assert all(x[key] <= y[key] for x, y in zip(links, links[1:]))
            delta = links[-1][key]-links[0][key]
            if counter == "bytes":
                assert delta >= totals["usefulBytes"]
            elif counter in ("dropped", "errors"):
                assert delta == 0
    trial = dict(utc=start["utc"], digest=sha256(raw).hexdigest(), points={}, investigate=[],
                 inputs=[start["os"], start["cpus"], start["harness"], model["script"], files["sha256"]])
    return select, trial


def analyze(folder, a, b, pilot, reverse, check, costs):
    if not __debug__:
        raise RuntimeError("enable assertions")
    digests = {k: sha256(p.read_bytes()).hexdigest() for k, p in zip("AB", (a, b))}
    assert digests["A"] != digests["B"]
    pairs = 0 if pilot else 6
    previous, inputs = "", None
    trials, metrics, flags = {}, {}, []
    for i in range(pairs+1):
        for side in ("BA" if bool(i%2) == reverse else "AB"):
            key = f"{side}-{i}"
            t = check(folder/(key+".jsonl"), digests[side], pilot, i, reverse)
            assert previous < t["utc"] and (inputs is None or t["inputs"] == inputs)
            previous, inputs = t["utc"], t["inputs"]
            trials[key] = t
            flags.extend(f"{key}.{v}" for v in t["investigate"])
    assert len(list(folder.glob("*.jsonl"))) == len(trials)
    if pairs:
        for phase, point in trials["A-1"]["points"].items():
            summary = metrics[phase] = {}
            for k in point:
                values = summary[k] = {}
                for side in "AB":
                    series = [trials[f"{side}-{i}"]["points"][phase][k] for i in range(1, pairs+1)]
                    values[side] = dict(median=median(series), min=min(series), max=max(series))
                x, y = (values[side]["median"] for side in "AB")
                if (k in costs and y > 1.05*x) or (k == "rateMbps" and y < .95*x):
                    flags.append(phase+"."+k)
    return dict(result="PASS", trials=trials, pairs=pairs, reverse=reverse, investigate=flags,
                metrics=metrics, sha256=digests)


def main(description, check, costs):
    parser = ArgumentParser(description=description)
    for key in ("folder", "a", "b"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    result = analyze(args.folder, args.a, args.b, args.pilot, args.reverse, check, costs)
    (args.folder/"report.json").write_text(json.dumps(result, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    print(result["result"], result["pairs"], result["investigate"])
