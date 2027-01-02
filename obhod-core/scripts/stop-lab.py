#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the receipt and the actual child exit separately. Loopback only."""
import argparse
import hashlib
import json
import pathlib
import subprocess
import tempfile
import time

from accept import LO, Runner, port

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("binary", type=pathlib.Path)
p.add_argument("--count", type=int, default=200)
opts = p.parse_args()
print(json.dumps(dict(sha256=hashlib.sha256(opts.binary.read_bytes()).hexdigest(),
                      trials=opts.count)), flush=True)
bad = 0
for i in range(opts.count):
    with tempfile.TemporaryDirectory() as d:
        r = Runner(opts.binary, d)
        r.write(dict(schema=1, revision="initial", listen=f"{LO}:{port()}", final="block"))
        try:
            started = r.start()
            if i%2:
                r.call("status", args=("-metrics",))
            at = time.monotonic()
            result = subprocess.run([*r.command, "stop", "-ipc", r.ipc], capture_output=True, timeout=30)
            ack = (time.monotonic()-at)*1000
            try:
                exitcode = r.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                exitcode = None
            try:
                reply = json.loads(result.stdout)
            except ValueError:
                reply = {}
            ok = exitcode == result.returncode == 0 and reply.get("result") == "stopping" and all(
                reply.get(k) == started[k] for k in ("pid", "started", "active"))
            bad += not ok
            print(json.dumps(dict(trial=i, pid=started["pid"], cli=result.returncode, result=reply.get("result"),
                                  code=(reply.get("error") or {}).get("code"), child=exitcode,
                                  ack_ms=ack, exit_ms=(time.monotonic()-at)*1000, ok=ok)), flush=True)
        finally:
            if r.process is not None and r.process.poll() is None:
                r.process.kill()
                r.process.wait()
raise SystemExit(1 if bad else 0)
