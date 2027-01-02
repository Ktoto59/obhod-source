#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent checks on Linux descriptor census records. No process or network access."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

PHASES = {"base": (0, 0, 0, 0), "tcp-47": (47, 0, 8, 3), "tcp-75": (75, 0, 8, 3),
          "tcp-132": (132, 0, 8, 3), "mixed": (132, 26, 8, 3), "retired": (132, 26, 158, 4),
          "closed": (0, 0, 0, 0)}
INGRESS = ("socks", "tun")
PAYLOAD = sha256(bytes(range(256)) * 128 * 4).hexdigest()


def one(path, digest, ingress, pilot):
    raw = path.read_bytes()
    rows = [json.loads(line) for line in raw.splitlines()]

    def select(name):
        return [r for r in rows if r["event"] == name]

    assert [r["seq"] for r in rows] == list(range(1, len(rows)+1))
    assert all(a["elapsed"] <= b["elapsed"] for a, b in zip(rows, rows[1:]))
    start, = select("start")
    model, = select("model")
    files, = select("lists")
    bulk, = select("bulk")
    assert start["sha256"] == digest and start["pilot"] is pilot and start["limit"] == 192 << 20
    assert start["gomaxprocs"] == "2" and len(start["cpus"]) == 2
    assert model["ingress"] == ingress and len(files["sha256"]) == 9
    assert model["script"] == sha256(Path(__file__).with_name("fd-lab.py").read_bytes()).hexdigest()
    assert start["harness"] == sha256(Path(__file__).with_name("burst-lab.py").read_bytes()).hexdigest()
    assert rows[-1]["event"] == "result" and rows[-1]["result"] == "PASS"
    assert rows[-1]["totals"] == dict(tcp=136, udp=52, applied=4, usefulBytes=16 * 32768)
    assert rows[-2]["event"] == "exit" and rows[-2]["code"] == 0 and rows[-2]["routesRestored"]
    assert bulk["digests"] == [PAYLOAD] * 4 and bulk["expected"] == PAYLOAD
    assert (bulk["tcp"], bulk["udp"]) == (132, 26)
    assert [r["to"] for r in select("apply")] == [1, 2, 3, 4]
    route = 0
    for item in rows:
        kind = item["event"]
        if kind == "apply":
            route += 1
            assert item["result"] == "applied" and item["active"] == f"r{route}" and item["generation"] == route+1
            assert rows[item["seq"]]["event"] == "connect"
        if kind == "connect":
            assert [item["expected"]] == [item["actual"]] == item["receiver"] == ["AB"[route % 2]]
        if kind in ("sample", "exit"):
            events = item["cgroup"]["events"]
            assert events["oom"] == events["oom_kill"] == 0
    assert len(select("connect")) == 136
    assert [r["revision"] for r in select("connect")].count(4) == 1
    samples, links, counts = (select(k) for k in ("sample", "interface", "descriptors"))
    assert [s["phase"] for s in samples] == ["startup", *PHASES]
    assert [c["phase"] for c in counts] == list(PHASES)
    assert [s["seq"] + 1 for s in samples] == [r["seq"] for r in links]
    for s, link in zip(samples, links, strict=True):
        assert s["pid"] == start["pid"] and s["started"] == start["started"]
        assert s["phase"] == link["phase"] and link["index"] == start["index"]
        assert s["active"] == f'r{s["revision"]}'
    assert [s["revision"] for s in samples] == [0, 0, 3, 3, 3, 3, 4, 4]
    delta = {}
    for side in ("rx", "tx"):
        for name in ("bytes", "packets", "errors", "dropped"):
            key = side + "_" + name
            assert all(a[key] <= b[key] for a, b in zip(links, links[1:]))
            delta[key] = links[-1][key]-links[0][key]
        # A background link control frame does not count as a payload transfer.
        assert (delta[side + "_bytes"] >= 16 * 32768) == (ingress == "tun")
    result = {}
    for s, c in zip(samples[1:], counts, strict=True):
        phase, go = s["phase"], s["go"]
        assert c["seq"] == s["seq"] + 2 and c["phase"] == phase
        assert (s["tcp"], s["udp"], s["old"], go["oldGenerations"]) == PHASES[phase]
        if phase in ("base", "closed"):
            assert go["heldOutbounds"] == 0 and go["probeTimers"] == 1
        kinds = c["kinds"]
        assert c["total"] == sum(kinds.values()) and c["pairs"] * 2 <= kinds["pipe"]
        assert all(v >= 0 for v in kinds.values()) and c["readUs"] > 0
        assert s["pssKiB"] and s["proc"]["rss"]
        result[phase] = dict(fd=c["total"], pipe=kinds["pipe"], pairs=c["pairs"], sockets=kinds["socket"],
                             rssKiB=s["proc"]["rss"]/1024, pssKiB=s["pssKiB"], slab=c["memory"]["slab"],
                             sockBytes=c["memory"]["sock"], go=go["goroutines"], costUs=c["readUs"],
                             changed=int(s["proc"]["fd"] != c["total"] or bool(kinds.get("closed"))))
    return dict(sha256=sha256(raw).hexdigest(), utc=start["utc"], points=result, link=delta,
                inputs=[start["cpus"], start["os"], start["harness"], model["script"], files["sha256"],
                        counts[0]["soft"], counts[0]["hard"]])


def analyze(folder, a, b, pilot, reverse):
    if not __debug__:
        raise RuntimeError("enable assertions")
    digests = {key: sha256(file.read_bytes()).hexdigest() for key, file in zip("AB", (a, b))}
    assert digests["A"] != digests["B"]
    pairs = 0 if pilot else 6
    trials, expected, flags = {}, None, []
    for i in range(pairs+1):
        for ingress in INGRESS[::(-1 if i % 2 else 1)]:
            for side in ("BA" if bool(i % 2) == reverse else "AB"):
                name = f"{ingress}-{side}-{i}"
                t = one(folder/(name+".jsonl"), digests[side], ingress, pilot)
                if expected is not None:
                    assert previous < t["utc"] and t["inputs"] == expected
                previous, expected = t["utc"], t["inputs"]
                trials[name] = t
                if any(p["changed"] for p in t["points"].values()):
                    flags.append(name + ".non_atomic")
                if any(t["link"][s+k] for s in ("tx_", "rx_") for k in ("dropped", "errors")):
                    flags.append(name + ".link")
                if t["points"]["closed"]["fd"] != t["points"]["base"]["fd"]:
                    flags.append(name + ".remaining")
    assert len(list(folder.glob("*.jsonl"))) == len(trials)
    stats = {}
    if pairs:
        for ingress in INGRESS:
            stats[ingress] = {}
            for phase in PHASES:
                summary = stats[ingress][phase] = {}
                for key in trials[f"{ingress}-A-0"]["points"][phase]:
                    ab = [[trials[f"{ingress}-{side}-{n}"]["points"][phase][key]
                           for n in range(1, pairs+1)] for side in "AB"]
                    summary[key] = {side: dict(min=min(v), median=median(v), max=max(v))
                                    for side, v in zip("AB", ab)}
                    summary[key]["pairedDelta"] = [y-x for x, y in zip(*ab)]
                    if key in ("fd", "rssKiB", "pssKiB") and median(ab[1]) > 1.05 * median(ab[0]):
                        flags.append(f"{ingress}.{phase}.{key}")
    return dict(result="PASS", pairs=pairs, reverse=reverse, sha256=digests, investigate=flags,
                trials=trials, metrics=stats)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    for opt in ("folder", "a", "b"):
        parser.add_argument(opt, type=Path)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    data = analyze(args.folder, args.a, args.b, args.pilot, args.reverse)
    (args.folder/"report.json").write_text(json.dumps(data, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    print(data["result"], "pairs", data["pairs"], "investigate", data["investigate"])
