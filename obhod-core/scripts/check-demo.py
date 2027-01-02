#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the literal CONFIGURATION.md examples with a new state directory."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading

from accept import Runner


def demo(exe):
    if not __debug__:
        raise RuntimeError("assertions required")
    scripts = Path(__file__).resolve().parent
    fixtures = scripts.parent / "testdata"
    with contextlib.ExitStack() as stack:
        peer = stack.enter_context(subprocess.Popen([sys.executable, scripts/"demo-exits.py"],
                                                     stdout=subprocess.PIPE))
        stack.callback(peer.terminate)
        ready = queue.SimpleQueue()
        threading.Thread(target=lambda: ready.put(peer.stdout.readline()), daemon=True).start()
        if not ready.get(timeout=10).startswith(b"127.0.0.1"):
            raise RuntimeError("demo receivers unavailable")
        runner = Runner(exe, stack.enter_context(tempfile.TemporaryDirectory()))
        runner.file = fixtures / "local-a.json"
        stack.callback(runner.stop)
        start = runner.start()
        seen = []

        def observe(label, revision, generation):
            assert peer.poll() is None
            status = runner.call("status", args=["-metrics"])
            assert status["active"] == revision and status["generation"] == generation
            assert status["pid"] == start["pid"] and status["started"] == start["started"]
            body = subprocess.check_output(["curl.exe" if os.name=="nt" else "curl", "-q", "-fsS",
                                             "--max-time", "5", "--noproxy", "never.test",
                                             "--socks5-hostname", "127.0.0.1:19080", "http://127.0.0.1:19083/"],
                                            timeout=10)
            assert body == label.encode()
            seen.append(dict(exit=label, active=revision, generation=generation))

        observe("A","lab-a",1)
        candidate = ["-config", str(fixtures/"local-b.json")]
        assert runner.call("plan",args=candidate)["active"]=="lab-a"
        observe("A","lab-a",1)
        runner.call("apply",args=candidate)
        observe("B","lab-b",2)
        runner.call("rollback",args=["-base","lab-b","-revision","lab-undo"])
        observe("A","lab-undo",3)
        runner.stop()
        return dict(result="PASS",observations=seen,pid=start["pid"],started=start["started"],
                    binary=hashlib.sha256(exe.read_bytes()).hexdigest())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("executable",type=Path)
    print(json.dumps(demo(cli.parse_args().executable.resolve(strict=True)),indent=2))
