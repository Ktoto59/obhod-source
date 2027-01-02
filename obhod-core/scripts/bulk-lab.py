#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Longer, equally sized transfers; separate child CPU and controller work."""
import argparse
import contextlib
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import time
import traceback

from benchmark import BULK, BULK_HASH, Lab, LO
from benchstats import HOST_CLOCK, host_clock as clock, sample


def extra(child, group):
    if os.name == "nt":
        handle = c.c_void_p(int(child._handle))
        kernel = c.WinDLL("kernel32", use_last_error=True)
        cycles, counters = c.c_uint64(), (c.c_uint64*6)()
        if not (kernel.QueryProcessCycleTime(handle, c.byref(cycles))
                and kernel.GetProcessIoCounters(handle, c.byref(counters))):
            raise c.WinError(c.get_last_error())
        return dict(cpuCycles=cycles.value, readOps=counters[0], writeOps=counters[1], otherOps=counters[2])
    proc = Path("/proc") / str(child.pid)
    cpu = {key: int(n) for key, n in (line.split() for line in (group / "cpu.stat").read_text().splitlines())}
    io = {key: int(n) for key, n in (line.split(": ") for line in (proc / "io").read_text().splitlines())}
    return dict(cpuUs=cpu["usage_usec"], userUs=cpu["user_usec"], systemUs=cpu["system_usec"],
                readCalls=io["syscr"], writeCalls=io["syscw"])


def one(args, report, binary, label):
    with contextlib.ExitStack() as stack:
        group = None
        if os.name == "posix":
            group = Path(tempfile.mkdtemp(prefix="obhod-bulk-", dir="/sys/fs/cgroup"))
            stack.callback(group.rmdir)
            path = Path(stack.enter_context(tempfile.TemporaryDirectory()))/"core"
            shutil.copy2(binary, path)
            path.chmod(0o700)
            binary = path
        report.update(sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), timings=[],
                      version=subprocess.check_output([str(binary), "version"], timeout=10).decode())
        label = "legacy-lite" if label == "legacy" else "native-"+label
        lab = Lab(stack, binary, label, args)
        if group:
            # The candidate and the control join their own fresh cgroup before
            # exec. No helper CLI or Python process contributes during bulk.
            cmd = ["sh", "-ec", 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"', "_", str(group)]
            if lab.native:
                original = lab.runner.command
                lab.runner.command = cmd+original
            else:
                wrapper = binary.parent/"run.sh"
                wrapper.write_text('#!/bin/sh\necho $$ > "' + str(group/'cgroup.procs') +
                                   '" || exit 1\nexec "' + str(binary) + '" "$@"\n')
                wrapper.chmod(0o700)
                lab.binary = str(wrapper)
        report["list"] = lab.write_list(100, True)
        lab.runner.write(lab.config("A"))
        started = clock()
        report["startMs"] = lab.start("A")
        report["startHostMs"] = (clock() - started) * 1000
        if lab.native and group:
            lab.runner.command = original
        lab.revision = 1
        lab.wait_checks()
        if group:
            assert (group/"cgroup.procs").read_text().split() == [str(lab.child.pid)]
        original_proxy = lab.proxy
        if label == "native-direct":
            lab.proxy = (LO, lab.exit["A"])
        for _ in range(3):
            lab.request("A", "/bulk")
        time.sleep(.5)
        report["before"] = sample(lab.child)
        a = extra(lab.child, group)
        own = time.process_time()
        adjusted = time.perf_counter()
        t0 = clock()
        for _ in range(args.count):
            tick = clock()
            lab.request("A", "/bulk")
            report["timings"].append(1000*(clock()-tick))
        sec = clock()-t0
        report.update(clock=HOST_CLOCK, perfElapsed=time.perf_counter()-adjusted)
        controller = time.process_time()-own
        b = extra(lab.child, group)
        report["after"] = sample(lab.child)
        report.update(bytes=args.count*len(BULK), valueHash=BULK_HASH, elapsed=sec,
                      mibSec=args.count*len(BULK)/(1 << 20)/sec, controllerCpu=controller,
                      cpu=report["after"]["cpu"]-report["before"]["cpu"], failCount=0,
                      probes=len(lab.probes), pid=lab.child.pid, counters={k: b[k]-a[k] for k in a})
        report["cpuPrecise"] = report["counters"]["cpuUs"]/1e6 if group else report["cpu"]
        # Independent equal-time window. Finish and validate the boundary
        # transfer even though only responses complete by the cutoff count.
        if args.seconds:
            window = report["window"] = dict(seconds=args.seconds, attempted=0, completed=0,
                                             verified=0, bytes=0)
            adjusted = time.perf_counter()
            begin = clock()
            now = begin
            while now < begin+args.seconds:
                window["attempted"] += 1
                lab.request("A", "/bulk")
                now = clock()
                window["verified"] += 1
                if now <= begin+args.seconds:
                    window["completed"] += 1
                    window["bytes"] += len(BULK)
            window.update(mibSec=window["bytes"]/(1 << 20)/args.seconds,
                          perfElapsed=time.perf_counter()-adjusted,
                          finishMs=(now-begin-args.seconds)*1000)
            assert window["completed"] > 0
        lab.proxy = original_proxy
        report.update(early=lab.early, probes=len(lab.probes))
        assert not lab.early and len(lab.probes) == 50 and lab.child.poll() is None
        if group:
            report["cgroupPeak"] = int((group/"memory.peak").read_text())
            report["memoryEvents"] = {k: int(n) for k, n in
                                      (row.split() for row in (group/"memory.events").read_text().splitlines())}
            assert not any(report["memoryEvents"][k] for k in ("oom", "oom_kill"))
        lab.stop()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--legacy", type=Path)
    p.add_argument("--pairs", type=int, default=6)
    p.add_argument("--count", type=int, default=192)
    p.add_argument("--seconds", type=float, default=3, help="independent equal-time window, zero disables")
    p.add_argument("--reverse", action="store_true")
    args = p.parse_args()
    if not __debug__ or args.count <= 0 or args.pairs < 1 or not 0 <= args.seconds <= 60:
        raise ValueError("positive sizes and enabled assertions required")
    if os.name == "posix":
        if os.getpid() != 1 or Path("/proc/self/cgroup").read_text().strip() != "0::/":
            raise RuntimeError("use unshare -m -n -p -f --mount-proc")
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    args.output.mkdir(parents=True, exist_ok=False)
    binaries = {"A": args.a, "B": args.b}
    if args.legacy:
        binaries.update(legacy=args.legacy, direct=args.b)
    failed = 0
    for trial in range(args.pairs+1):
        labels = list(binaries)
        if bool(trial%2) == args.reverse:
            labels[:2] = reversed(labels[:2])
        if trial%2 and args.legacy:
            labels[2:] = reversed(labels[2:])
        for label in labels:
            output = args.output/f"{label}-{trial}.json"
            data = dict(result="FAIL", trial=trial, count=args.count, label=label,
                        startedUtc=time.time(), platform=platform.platform())
            try:
                one(args, data, binaries[label], label)
                data["result"] = "PASS"
            except Exception:
                failed += 1
                data.update(error=traceback.format_exc(limit=4), failCount=1)
            finally:
                output.write_text(json.dumps(data, indent=2)+"\n")
                print(trial, label, data["result"], data.get("mibSec"), data.get("cpuPrecise"), flush=True)
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
