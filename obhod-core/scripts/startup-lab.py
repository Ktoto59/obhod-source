#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measure first launch, normal restart and recovery on a warm host, including the first route."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import tempfile
import time
import traceback

from benchmark import Lab, clock
from benchstats import HOST_CLOCK, host_clock, sample, percentiles


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Timed(Lab):
    def request(self, *args, **kwargs):
        first = self.first is None
        if first:
            self.first = {"beforeMs": (clock()-self.origin)*1e3,
                          "beforeHostMs": (host_clock()-self.host_origin)*1e3}
        result = super().request(*args, **kwargs)
        if first:
            self.first.update(exit=result, decisionMs=(clock()-self.origin)*1e3,
                              decisionHostMs=(host_clock()-self.host_origin)*1e3)
        return result


def run(args, label, binary, out):
    with contextlib.ExitStack() as stack:
        lab = Timed(stack, binary, "legacy-lite" if label == "legacy" else "native-"+label, args)
        out["list"] = lab.write_list(100, True)
        lab.runner.write(lab.config("A"))
        for phase in ("fresh", "restart", "recovery"):
            point = dict(phase=phase)
            out["points"].append(point)
            lab.first = None
            lab.origin = clock()
            lab.host_origin = host_clock()
            point["startMs"] = lab.start("A")
            point["startHostMs"] = (host_clock()-lab.host_origin)*1000
            point.update(**lab.first, sample=sample(lab.child), pid=lab.child.pid)
            assert 0 < point["beforeHostMs"] <= point["decisionHostMs"] <= point["startHostMs"]
            point["checks"] = lab.wait_checks()
            lab.request("A", dest=("x000009.bench.test", 18088))
            assert point["checks"] == 50
            if lab.native:
                status = lab.runner.call("status")
                assert status["active"] == status["saved"] == "rev1" and status["generation"] == 1
                point.update(active=status["active"], started=status["started"],
                             journal=dict(bytes=lab.runner.state.stat().st_size, hash=sha(lab.runner.state),
                                          mtime=lab.runner.state.stat().st_mtime_ns))
                assert point["journal"] == out["points"][0]["journal"]
            child = lab.child
            before = clock()
            host = host_clock()
            if phase == "restart":
                child.kill()
                child.wait(timeout=8)
                assert child.returncode
            lab.stop()
            point.update(stopMs=(clock()-before)*1000, stopHostMs=(host_clock()-host)*1000,
                         code=child.returncode)
            if lab.native and phase != "restart":
                assert not child.returncode
            if lab.native and phase == "restart":
                # The recovery run must use the durable journal by itself.
                lab.runner.file.unlink()
                lab.listfile.unlink()
        out["early"] = lab.early
        if lab.native:
            assert len({p["started"] for p in out["points"]}) == 3
        assert all(r["exit"] == "A" for r in out["points"]) and not lab.early
        assert len(lab.probes) == 150


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--previous", type=Path, help="prior build lacking the durable staging lease")
    p.add_argument("--legacy", type=Path)
    p.add_argument("--pairs", type=int, default=30)
    p.add_argument("--reverse", action="store_true")
    args = p.parse_args()
    if not __debug__ or not 1 <= args.pairs <= 120:
        raise ValueError("invalid run options")
    if os.name == "posix" and (os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")
                               or socket.if_nameindex() != [(1, "lo")]):
        raise RuntimeError("run with unshare -n and loopback up")
    args.output.mkdir(parents=True, exist_ok=False)
    binaries = {"A": args.a, "B": args.b}
    if args.previous:
        binaries["previous"] = args.previous
    if args.legacy:
        binaries["legacy"] = args.legacy
    manifest = dict(os=platform.platform(), clock=HOST_CLOCK, python=platform.python_version(),
                    harness=sha(Path(__file__)), benchstats=sha(Path(__file__).with_name("benchstats.py")),
                    sha256={k: sha(b) for k, b in binaries.items()}, pairs=args.pairs, reverse=args.reverse,
                    versions={k: subprocess.check_output([str(b), "version"], timeout=10).decode()
                              for k, b in binaries.items()})
    (args.output/"fixture.json").write_text(json.dumps(manifest, indent=2)+"\n")
    failed = []
    with tempfile.TemporaryDirectory() as temp:
        if os.name == "posix":
            for k, original in binaries.items():
                exe = Path(temp)/k
                shutil.copy2(original, exe)
                exe.chmod(0o700)
                assert sha(exe) == manifest["sha256"][k]
                binaries[k] = exe
        for i in range(args.pairs+1):
            order = list(binaries)
            if bool(i % 2) == args.reverse:
                order.reverse()
            for key in order:
                path = args.output/f"{key}-{i}.json"
                out = dict(startedUtc=time.time(), result="FAIL", label=key, trial=i,
                           sha256=manifest["sha256"][key], points=[])
                try:
                    run(args, key, binaries[key], out)
                    out["result"] = "PASS"
                except Exception:
                    out["error"] = traceback.format_exc(limit=4)
                    failed.append(path.name)
                path.write_text(json.dumps(out, indent=2)+"\n")
                print(i, key, out["result"], [x.get("startMs") for x in out["points"]], flush=True)
    summary = {"failed": failed, "result": "FAIL" if failed else "PASS", "series": {}}
    for k in binaries:
        rows = [json.loads((args.output/f"{k}-{n}.json").read_text()) for n in range(1, args.pairs+1)]
        assert all(r["sha256"] == manifest["sha256"][k] for r in rows)
        # An early wrong route contributes to the failure count, never to
        # successful latency. Keep the complete raw attempts on disk.
        summary["series"][k] = {
            phase: {name: percentiles([p[name] for r in rows if r["result"] == "PASS"
                                       for p in r["points"] if p["phase"] == phase])
                    for name in ("startMs", "beforeMs", "decisionMs", "stopMs",
                                 "startHostMs", "beforeHostMs", "decisionHostMs", "stopHostMs")}
            for phase in ("fresh", "restart", "recovery")}
    (args.output/"summary.json").write_text(json.dumps(summary, indent=2)+"\n")
    raise SystemExit(int(bool(failed)))


if __name__ == "__main__":
    main()
