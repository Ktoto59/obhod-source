#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise denied replacement AND denied cleanup under ordinary Windows handles."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from accept import DATA, LO, Exit, Runner, download, port, serve


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test(binary):
    with contextlib.ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        gate, events = threading.Event(), []
        nodes = []
        for label in "AB":
            host, p = serve(stack, Exit, label, events, gate)
            nodes.append(dict(id=label, type="socks5", server=host, port=p))
        proxy, dest = (LO, port()), (LO, 8443)
        a = dict(schema=1, revision="a", listen="%s:%d" % proxy, final="A", nodes=nodes)
        b = dict(a, base="a", revision="b", final="B")
        core = Runner(binary, folder)
        stack.callback(core.stop)
        stack.callback(gate.set)
        core.write(a)
        started = core.start()
        before = digest(core.state)
        s, reply, first = download(proxy, dest, "A", True)
        stack.callback(s.close)
        stack.callback(reply.close)
        def apply():
            cli = subprocess.run([*core.command, "apply", "-ipc", core.ipc], input=json.dumps(b).encode(),
                                 capture_output=True, timeout=8)
            payload = json.loads(cli.stdout)
            return dict(code=cli.returncode, active=payload.get("active"), result=payload["result"],
                        error=payload.get("error", {}).get("code"))
        def residue():
            files = list(folder.glob(".obhod-commit-*"))
            return [p.stat().st_size for p in files]
        assert not residue()
        with ThreadPoolExecutor(max_workers=1) as workers, core.state.open("rb"):
            future = workers.submit(apply)
            deadline = time.monotonic()+3
            while True:
                files = list(folder.glob(".obhod-commit-*"))
                if files:
                    stage, = files
                    try:
                        reader = stage.open("rb")
                    except PermissionError:
                        # The name can become visible before its handle admits a
                        # reader. Wait for that handle, not another apply call.
                        pass
                    else:
                        break
                assert time.monotonic() < deadline and not future.done(), "missed staging"
                time.sleep(.002)
            with reader:
                denied = future.result(timeout=10)
                assert denied["code"] == 2 and denied["active"] == "a" and denied["error"] == "commit_failed"
                assert stage.exists()
        assert before == digest(core.state)
        download(proxy, dest, "A")
        remaining = residue()
        after = apply()
        status = core.call("status")
        assert status["pid"] == started["pid"] and status["started"] == started["started"]
        assert status["active"] == after["active"]
        download(proxy, dest, status["active"].upper())
        gate.set()
        valid = hashlib.sha256(first+reply.read()).digest() == hashlib.sha256(DATA).digest()
        assert valid
        after_retry = residue()
        core.stop()
        recovered = core.start()
        assert recovered["active"] == after["active"]
        if recovered["active"] != "b":
            assert core.call("apply", b)["active"] == "b"
        download(proxy, dest, "B")
        core.stop()
        return dict(denied=denied, afterUnlock=after, receivers=[e[0] for e in events], keptDownload=valid,
                    beforeRetry=remaining, afterRetry=after_retry, restored=recovered["active"],
                    residueAfterRestart=residue())


if __name__ == "__main__":
    if os.name != "nt" or not __debug__:
        raise SystemExit("requires Windows with assertions enabled")
    if len(sys.argv) < 3:
        raise SystemExit("usage: staging-retry.py output.jsonl obhod-core.exe [binary ...]")
    target = Path(sys.argv[1])
    failed = False
    with target.open("x", encoding="utf-8") as f:
        for arg in sys.argv[2:]:
            exe = Path(arg)
            for i in range(3):
                result = dict(sha=digest(exe), run=i+1, **test(exe))
                ok = (result["afterUnlock"] == dict(code=0, active="b", result="applied", error=None)
                      and result["receivers"] == ["A", "A", "B", "B"] and result["restored"] == "b"
                      and not result["afterRetry"] and not result["residueAfterRestart"])
                result["result"] = "PASS" if ok else "FAIL"
                failed |= not ok
                print(json.dumps(result), file=f, flush=True)
                print(result["sha"][:10], i+1, result["afterUnlock"], result["residueAfterRestart"], flush=True)
    if failed:
        raise SystemExit(1)
