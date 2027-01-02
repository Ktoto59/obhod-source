#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Repeated change / release / idle cycles on loopback. All timings are diagnostic."""
import argparse
import collections
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import statistics
import tempfile
import time
import traceback

from accept import DATA, LO, Direct, Exit, Runner, download, port, serve
from benchstats import percentiles, sample
from childstats import child_details

spec = importlib.util.spec_from_file_location("lab", Path(__file__).with_name("resource-lab.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
clock = time.perf_counter


def profile(folder, n):
    (folder / f"request-{n}").touch(exist_ok=False)
    end = clock()+12
    while not (folder / f"done-{n}").exists():
        if clock() > end:
            raise TimeoutError("missing diagnostic checkpoint")
        time.sleep(.05)


def test(args, report):
    with contextlib.ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        r = Runner(args.binary, folder)
        command = r.command
        group = None
        if args.limit_mib:
            if os.name != "posix" or Path("/proc/self/cgroup").read_text().strip() != "0::/":
                raise RuntimeError("use a disposable Linux cgroup v2 lab")
            group = Path(tempfile.mkdtemp(prefix="obhod-retention-", dir="/sys/fs/cgroup"))
            stack.callback(group.rmdir)
            (group/"memory.max").write_text(str(args.limit_mib << 20))
            if (group/"memory.swap.max").exists():
                (group/"memory.swap.max").write_text("0")
            r.command = ["sh", "-ec", 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"', "_", str(group), *command]
        r.pipe_waits = 0
        gate = lab.Gate(args.changes)
        events = []
        target = serve(stack, Direct, "direct", events, gate)
        exits = [serve(stack, Exit, name, events, gate) for name in "AB"]
        nodes = [dict(id=n, type="socks5", server=LO, port=p) for n, (_, p) in zip("AB", exits)]
        proxy = LO, port()

        def config(i):
            return dict(schema=1, revision=f"r{i}", base=f"r{i-1}" if i else "", listen="%s:%d" % proxy,
                        nodes=nodes, final="block", rules=[dict(id="route", cidrs=[LO+"/32"], target="AB"[i%2])])

        r.write(config(0))
        stack.callback(r.stop)
        stack.callback(gate.set)
        start = clock()
        first = r.start()
        r.command = command
        if group:
            assert (group/"cgroup.procs").read_text().split() == [str(r.process.pid)]
        report.update(pid=first["pid"], started=first["started"])
        i = checkpoint = 0
        totals = report["counts"]

        def call(command, **kv):
            reply = lab.frame(r, dict(ipc=1, command=command, **kv))
            assert reply["pid"] == first["pid"] and reply["started"] == first["started"]
            assert reply["active"] == reply["saved"] == f"r{i}" and reply["generation"] == i+1
            return reply

        def record(tag, released=False, capture=False):
            nonlocal checkpoint
            time0 = clock()
            reply = call("status", metrics=True, settled=True)
            go = reply["metrics"]
            measured = sample(r.process)
            details = child_details(r.process, threads=tag not in ("load", "released"))
            entry = dict(tag=tag, cycle=cycle, changes=i, counts=dict(totals), seconds=clock()-start, go=go,
                         old=reply["oldFlows"], tcp=reply["tcp"], udp=reply["udp"], **measured, **details)
            entry["sampleMs"] = (clock()-time0)*1000
            if group:
                entry["groupBytes"] = int((group/"memory.current").read_text())
                assert entry["memoryEvents"]["oom"] == entry["memoryEvents"]["oom_kill"] == 0
            if capture and args.profile:
                checkpoint += 1
                profile(args.profile, checkpoint)
                entry["checkpoint"] = checkpoint
            report["samples"].append(entry)
            assert go["probeTimers"] == 1
            if released:
                assert entry["old"] == entry["tcp"] == entry["udp"] == 0
                assert go["oldGenerations"] == go["heldOutbounds"] == 0
            return entry

        def other_commands():
            before = r.state.stat().st_mtime_ns
            saved = hashlib.sha256(r.state.read_bytes()).digest()
            assert call("apply", config=config(i))["result"] == "noop"
            totals["noop"] += 1
            assert call("apply", config=dict(config(i+1), base=f"r{i-1}"))["error"]["code"] == "conflict"
            totals["conflicts"] += 1
            rejected = call("apply", config=dict(config(i+1), unexpected=True))
            assert rejected["result"] == "error" and rejected["error"]["code"] not in ("conflict", "resource_limit")
            totals["rejected"] += 1
            assert r.state.stat().st_mtime_ns == before and hashlib.sha256(r.state.read_bytes()).digest() == saved

        cycle = 0
        opened = record("startup", True, True)
        for cycle in range(1, args.cycles+1):
            gate.clear()
            sock, reply, initial = download(proxy, target, "AB"[i%2], True)
            ack, cost = [], []
            try:
                for k in range(1, args.changes+1):
                    i += 1
                    cfg = config(i)
                    t = clock()
                    res = call("apply", config=cfg)
                    ack.append((clock()-t)*1000)
                    cost.append(res["durationUs"]/1000)
                    assert res["result"] == "applied" and res["oldFlows"] >= 1
                    totals["applied"] += 1
                    if k % 50 == 0 or k == args.changes:
                        download(proxy, target, "AB"[i%2])
                        totals["routeChecks"] += 1
                        other_commands()
                        v = record("load")
                        assert v["go"]["oldGenerations"] >= 1
                record("held", capture=True)
                gate.set()
                digest = hashlib.sha256(initial + reply.read()).hexdigest()
                assert digest == hashlib.sha256(DATA).hexdigest()
            finally:
                gate.set()
                reply.close()
                sock.close()
            end = clock()
            time.sleep(2)
            record("released", True)
            time.sleep(max(0, end+args.idle-clock()))
            quiet = record("idle", True, True)
            assert quiet["go"]["goroutines"] <= opened["go"]["goroutines"]+2
            report["cycles"].append(dict(cycle=cycle, sha256=digest, ackMs=percentiles(ack),
                                         applyMs=percentiles(cost), idleSec=clock()-end))
            print(cycle, dict(totals), quiet.get("handles", quiet.get("fd")), quiet["go"]["goroutines"], flush=True)
            write(args, report)
        if args.final_idle > args.idle:
            time.sleep(max(0, end+args.final_idle-clock()))
        record("final", True, True)
        r.stop()
        if group:
            report["groupPeak"] = int((group/"memory.peak").read_text())
            report["events"] = {k: int(v) for k, v in
                                (row.split() for row in (group/"memory.events").read_text().splitlines())}
            assert not (group/"cgroup.procs").read_text().strip()
            assert report["events"]["oom"] == report["events"]["oom_kill"] == 0
        report.update(exit=r.process.returncode, pipeWaits=r.pipe_waits, elapsedSec=clock()-start)
        assert report["exit"] == 0 and totals["applied"] == args.cycles * args.changes
        assert all(x[0] != "direct" for x in events)
        assert len(events) == totals["routeChecks"]+args.cycles
        metric = "handles" if os.name == "nt" else "fd"
        values = [s[metric] for s in report["samples"] if s["tag"] == "load"]
        idle = [s[metric] for s in report["samples"] if s["tag"] == "idle"]
        mid, late = len(values)//2, max(1, len(values)//5)
        growth = statistics.median(values[-late:])-statistics.median(values[mid:mid+late])
        report["growth"] = dict(metric=metric, inLoad=percentiles(values), midToEnd=growth, idle=idle)
        assert growth <= (24 if os.name == "nt" else 3), report["growth"]


def write(args, report):
    temp = args.output.with_suffix(".writing")
    temp.write_text(json.dumps(report, indent=2)+"\n")
    os.replace(temp, args.output)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--changes", type=int, required=True, help="real changes in each cycle")
    p.add_argument("--cycles", type=int, default=5)
    p.add_argument("--idle", type=float, default=35)
    p.add_argument("--final-idle", type=float, default=90)
    p.add_argument("--profile", type=Path, help="test executable only, profiles go in a new directory")
    p.add_argument("--limit-mib", type=int, choices=[96, 128, 192], help="private Linux cgroup for this child")
    args = p.parse_args()
    assert __debug__ and args.cycles > 0 and args.changes > 0 and args.idle >= 2 and not args.output.exists()
    if args.profile:
        args.profile.mkdir()
        os.environ["OBHOD_TEST_PROFILE_DIR"] = str(args.profile.resolve())
    report = dict(result="FAIL", platform=platform.platform(), sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  cycles=[], counts=collections.Counter(), samples=[], diagnostic=bool(args.profile),
                  harness=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  gomaxprocs=os.environ.get("GOMAXPROCS"), groupMiB=args.limit_mib,
                  changes=args.changes, idle=args.idle, finalIdle=args.final_idle)
    try:
        test(args, report)
        report["result"] = "PASS"
    except BaseException:
        report["failure"] = traceback.format_exc(limit=5)
        raise
    finally:
        write(args, report)


if __name__ == "__main__":
    main()
