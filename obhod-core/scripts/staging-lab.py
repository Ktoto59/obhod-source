#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Repeat a hard stop between sync and replace in a single state directory."""
import argparse
import contextlib
import importlib
import json
from pathlib import Path
import platform
import subprocess
import tempfile

from accept import LO, Runner, port

crash = importlib.import_module("commit-lab")


def test(args, root, report):
    listen = f"{LO}:{port()}"
    a = dict(schema=1, revision="a", listen=listen, final="block")
    names = [f"record{i:06d}.synthetic.test" for i in range(20000)]
    b = dict(a, revision="b", base="a", rules=[dict(id="names", domains=names, target="direct")])
    r = Runner(args.binary, root)
    r.write(a)
    try:
        r.start()
    finally:
        r.stop()
    # Neither an old unscoped file nor another owner's unrelated staging file
    # belongs to this writer. No directory-wide cleanup is acceptable.
    unowned = [root/".obhod-commit-314159", root/".obhod-commit-unrelated-24123"]
    for p in unowned:
        p.write_bytes(b"unrelated")
    sha = crash.sha(r.state)

    def residue():
        assert all(p.read_bytes() == b"unrelated" for p in unowned)
        files = [p for p in root.glob(".obhod-commit-*") if p not in unowned]
        return dict(files=len(files), bytes=sum(p.stat().st_size for p in files))

    for n in range(1, 7):
        case = dict(n=n)
        report["cycles"].append(case)
        with contextlib.ExitStack() as stack:
            interrupted = crash.launch(args.instrumented, root, "synced", stack)
            cmd = subprocess.Popen([*interrupted.command, "apply", "-ipc", interrupted.ipc],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stack.callback(crash.ensure_killed, cmd)
            cmd.stdin.write(json.dumps(b).encode())
            cmd.stdin.close()
            fault = {}
            crash.interrupt(interrupted, "synced", fault)
            assert cmd.wait(timeout=8) == 4 and json.loads(cmd.stdout.read())["error"]["code"] == "unavailable"
            assert crash.sha(r.state) == sha
            case.update(exit=fault["exit"], pid=fault["pid"], killed=residue())
            normal = Runner(args.binary, root)
            stack.callback(normal.stop)
            state = normal.start()
            assert state["active"] == "a" and not state.get("pending")
            case["started"] = residue()
            if n == 6:
                assert normal.call("apply", b)["active"] == "b"
            normal.stop()
            assert normal.process.returncode == 0
            case["stopped"] = residue()
        print(json.dumps(case), flush=True)
    try:
        assert r.start()["active"] == "b"
    finally:
        r.stop()
    report["final"] = residue()
    assert all(c["killed"]["files"] <= 1 and c["started"]["files"] == 0 for c in report["cycles"])
    assert report["final"]["files"] == 0
    report["result"] = "PASS"


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("instrumented", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    if not __debug__ or args.output.exists():
        raise SystemExit("Enable assertions and use a new output file")
    report = dict(result="FAIL", platform=platform.platform(), binary=crash.sha(args.binary),
                  overlay=crash.sha(args.instrumented), cycles=[])
    try:
        with tempfile.TemporaryDirectory() as directory:
            test(args, Path(directory), report)
    finally:
        args.output.write_text(json.dumps(report, indent=2)+"\n")
