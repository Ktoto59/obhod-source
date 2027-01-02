#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Count handles in the lab's own tagged Go helper at thread and I/O barriers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import threading

from benchstats import sample
from childstats import child_details


def experiment(helper, mode, lifetime, trial):
    with subprocess.Popen([str(helper), mode, lifetime], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NO_WINDOW,
                          env=dict(os.environ, GOMAXPROCS="4")) as child:
        timer = threading.Timer(90, child.kill)
        timer.start()
        try:
            for line in child.stdout:
                state = json.loads(line)
                assert state["width"] == 12 and state["procs"] == 4
                state.update(sample(child), **child_details(child, threads=True))
                assert state["osThreads"] > 0
                trial["samples"].append(state)
                child.stdin.write(b"\n")
                child.stdin.flush()
            trial["exit"] = child.wait(timeout=10)
        finally:
            timer.cancel()
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    assert trial["exit"] == 0
    expected = ["start"] + ["pinned", "first", "repeat", "released"] * 3 + ["end"]
    assert [r["phase"] for r in trial["samples"]] == expected
    assert [r["cycle"] for r in trial["samples"]] == [0] + [i for i in (1, 2, 3) for _ in range(4)] + [3]
    trial["result"] = "PASS"


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("helper", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    if not __debug__ or os.name != "nt" or args.output.exists():
        raise RuntimeError("requires Windows, assertions and a fresh report")
    data = dict(result="INCOMPLETE", os=platform.platform(), diagnostic=True, trials=[],
                helper=hashlib.sha256(args.helper.read_bytes()).hexdigest())
    for n, mode in enumerate(("idle", "file", "tcp", "pipe")):
        order = ["reuse", "retire"] if n % 2 == 0 else ["retire", "reuse"]
        for lifetime in order:
            trial = dict(mode=mode, lifetime=lifetime, samples=[], result="INCOMPLETE")
            data["trials"].append(trial)
            try:
                experiment(args.helper.resolve(), mode, lifetime, trial)
            finally:
                args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
            print(mode, lifetime, [s["handles"] for s in trial["samples"]], flush=True)
    data["result"] = "PASS"
    args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
