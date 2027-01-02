#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproduce a Windows crash after journal ownership changes IPC endpoints."""
import argparse
import contextlib
import importlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import traceback

from accept import LO, Runner, port

crash = importlib.import_module("commit-lab")
PAUSE = """
func labHandoff() {
    mark := os.Getenv("OBHOD_LAB_READY")
    if err := os.WriteFile(mark, []byte("unlocked"), 0600); err != nil { panic(err) }
    end := time.Now().Add(30*time.Second)
    for time.Now().Before(end) {
        if _, err := os.Stat(mark+".resume"); err == nil { return }
        time.Sleep(5*time.Millisecond)
    }
    os.Exit(98)
}
"""


def build(args):
    args.target = "windows"
    # No changes to production timing or lock operations. Pause the first
    # process exactly when it has finished closing the kernel handle.
    barriers = {"persist/writer_windows.go": [("lock.Close()", "lock.Close(); labHandoff()")]}
    crash.build(args, barriers=barriers, pause=PAUSE)


def test(args, root, kill_first, cases):
    a = dict(schema=1, revision="a", listen=f"{LO}:{port()}", final="block")
    b = dict(a, revision="b", base="a", rules=[dict(id="names", target="direct",
             domains=[f"record{i:06d}.synthetic.test" for i in range(20000)])])
    initial = Runner(args.binary, root)
    initial.write(a)
    unrelated = root / ".obhod-commit-unrelated"
    unrelated.write_bytes(b"other")

    def residue():
        assert unrelated.read_bytes() == b"other"
        files = [f for f in root.glob(".obhod-commit-*") if f != unrelated]
        return dict(files=len(files), bytes=sum(f.stat().st_size for f in files),
                    tickets=len(list(root.glob(".obhod-writer-*"))))

    for n in range(6):
        case = dict(n=n+1, killFirst=kill_first)
        cases.append(case)
        with contextlib.ExitStack() as stack:
            resume = root / "barrier.resume"
            resume.unlink(missing_ok=True)
            first = crash.launch(args.closing, root, "unlocked", stack)
            original = crash.sha(first.state)
            receipt = first.call("stop")
            crash.await_barrier(first, "unlocked")
            assert first.process.poll() is None
            case.update(firstPid=first.process.pid, receipt=receipt["result"], released=residue())
            second = crash.launch(args.synced, root, "synced", stack)
            assert second.ipc != first.ipc and first.state == second.state
            cmd = subprocess.Popen([*second.command, "apply", "-ipc", second.ipc],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stack.callback(crash.ensure_killed, cmd)
            cmd.stdin.write(json.dumps(b).encode())
            cmd.stdin.close()
            crash.await_barrier(second, "synced")
            case["synced"] = residue()
            assert case["synced"]["tickets"] == 1 and case["synced"]["files"] >= 1

            def finish_first():
                resume.touch(exist_ok=False)
                case["firstExit"] = first.process.wait(timeout=8)
                assert case["firstExit"] == 0

            if not kill_first:
                finish_first()
            failure = {}
            crash.interrupt(second, "synced", failure)
            assert cmd.wait(timeout=8) == 4 and json.loads(cmd.stdout.read())["error"]["code"] == "unavailable"
            if kill_first:
                finish_first()
            assert original == crash.sha(initial.state)
            case.update(secondPid=second.process.pid, secondExit=failure["exit"], killed=residue())
            normal = Runner(args.binary, root)
            stack.callback(normal.stop)
            state = normal.start()
            assert state["active"] == "a" and not state.get("pending") and original == crash.sha(initial.state)
            case.update(recovered=residue(), active=state["active"])
            normal.stop()
            assert normal.process.returncode == 0
            case["closed"] = residue()
            print(json.dumps(case), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="cmd", required=True)
    builder = cmd.add_parser("build")
    builder.add_argument("output", type=Path)
    builder.add_argument("--tags", required=True)
    check = cmd.add_parser("run")
    for arg in ("binary", "closing", "synced", "output"):
        check.add_argument(arg, type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    if args.cmd == "build":
        build(args)
        return
    if os.name != "nt" or args.output.exists():
        parser.error("use Windows and a new output path")
    info = dict(result="FAIL", platform=platform.platform(), cases=[], binary=crash.sha(args.binary),
                closing=crash.sha(args.closing), synced=crash.sha(args.synced))
    try:
        for order in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                test(args, Path(tmp), order, info["cases"])
        assert all(c["closed"] == dict(files=0, bytes=0, tickets=0) and c["recovered"]["files"] == 0
                   for c in info["cases"]), "unreclaimed journal after ownership handoff"
        info["result"] = "PASS"
    except Exception:
        info["error"] = traceback.format_exc()
        raise
    finally:
        args.output.write_text(json.dumps(info, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
