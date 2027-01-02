#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise independent writers on a private, unmanaged loopback instance."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import socket
import struct
import subprocess
import tempfile
import threading
import time

from accept import Exit, LO, Runner, exact, port, serve, socks

spec = importlib.util.spec_from_file_location("resource", Path(__file__).with_name("resource-lab.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity(path):
    s = path.stat()
    return [s.st_ino, s.st_mtime_ns, s.st_size, sha(path)]


def lose_response(runner, body):
    """Wait for the reply header, then drop the channel without decoding the reply."""
    raw = json.dumps(dict(body, ipc=1)).encode()
    with contextlib.ExitStack() as stack:
        if os.name == "nt":
            stream = stack.enter_context(lab.open_pipe(runner))
        else:
            sock = stack.enter_context(socket.socket(socket.AF_UNIX))
            sock.settimeout(15)
            sock.connect(runner.ipc)
            stream = stack.enter_context(sock.makefile("rwb", 0))
        msg = struct.pack("!I", len(raw)) + raw
        assert stream.write(msg) == len(msg)
        header = bytearray()
        while len(header) < 4:
            data = stream.read(4-len(header))
            if not data:
                raise EOFError("missing reply header")
            header.extend(data)
        size, = struct.unpack("!I", header)
        assert 0 < size < 8*1024*1024
        return size


def status(runner, operation):
    deadline = time.monotonic()+9
    while True:
        s = lab.frame(runner, dict(ipc=1, command="status", events=True, settled=True))
        if s.get("operation", 0) >= operation:
            assert s.get("operation", 0) == operation, s
            return s
        if time.monotonic() >= deadline:
            raise TimeoutError((operation, s))
        time.sleep(.03)


def run(binary, first, result):
    with contextlib.ExitStack() as stack:
        events = []
        r = Runner(binary, stack.enter_context(tempfile.TemporaryDirectory()))
        r.pipe_waits = 0
        target = (LO, port())
        exits = {n: serve(stack, Exit, n, events, None) for n in "AB"}
        proxy = (LO, port())
        spare = port()
        while spare == proxy[1]:
            spare = port()

        def cfg(revision, base, route):
            return dict(schema=1, revision=revision, base=base, final=route,
                        listen=f"{LO}:{spare if revision == 'mixed' else proxy[1]}",
                        nodes=[dict(id=n, type="socks5", server=ip, port=p) for n, (ip, p) in exits.items()])

        def probe(expected):
            before = len(events)
            conn, _ = socks(proxy, target)
            with conn:
                conn.sendall(b"x")
                assert exact(conn, 2) == expected.encode()+b"x"
            assert events[before:] == [(expected, "TCP", target)], events
            result.setdefault("firstExits", []).append(expected)

        def held():
            old.sendall(b"y")
            assert exact(old, 2) == b"Ay"

        def state(s, active, saved, generation):
            assert s["active"] == active and s["saved"] == saved and s["generation"] == generation, s
            assert s.get("pending", "") == (saved if active != saved else ""), s
            assert (s["pid"], s["started"]) == (start["pid"], start["started"]), s
            result.setdefault("states", []).append({k: s.get(k) for k in
                ("operation", "active", "saved", "pending", "generation", "result", "pid", "started")})

        r.write(cfg("seed", "", "A"))
        stack.callback(r.stop)
        start = r.start("-watch")
        initial = status(r, 0)
        state(initial, "seed", "seed", 1)
        old, _ = socks(proxy, target)
        stack.enter_context(old)
        held()
        requests = {n: cfg(n, "seed", "B") for n in ("manual", "watch", "mixed", "refresh")}
        gate = threading.Barrier(4, timeout=15)
        released = threading.Event()

        def contender(name):
            gate.wait()
            if first != "race" and name != first:
                assert released.wait(15)
            begin = time.perf_counter_ns()
            if name == "watch":
                r.write(requests[name])
                reply = dict(manifest=sha(r.file))
            elif name == "manual":
                p = subprocess.run([*r.command, "apply", "-ipc", r.ipc], input=json.dumps(requests[name]).encode(),
                                   capture_output=True, timeout=15)
                assert p.returncode in (0, 3), (p.stdout, p.stderr)
                m = json.loads(p.stdout)
                reply = dict(code=p.returncode, result=m["result"], saved=m["saved"],
                             error=m.get("error", {}).get("code"))
            else:
                reply = dict(droppedBytes=lose_response(r, dict(command="apply", config=requests[name])))
            return dict(reply, begin=begin, end=time.perf_counter_ns())

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            futures = {n: pool.submit(contender, n) for n in ("watch", "mixed", "manual")}
            gate.wait()
            if first != "race":
                try:
                    futures[first].result()
                    assert status(r, 1)["saved"] == first
                finally:
                    released.set()
            result["contenders"] = {n: f.result() for n, f in futures.items()}
        # All three have submitted, but the watcher's second read may still be pending.
        refresh = lab.frame(r, dict(ipc=1, command="apply", config=requests["refresh"]))
        assert refresh["error"]["code"] == "conflict"
        s = status(r, 4)
        winner = result["winner"] = s["saved"]
        assert winner in futures and refresh["saved"] == winner
        assert first == "race" or first == winner
        errors = sum(v["level"] == "error" for v in s["events"])
        result.update(rejections=errors, refreshOperation=refresh["operation"], refreshError=refresh["error"]["code"])
        assert errors == 3, s
        manual = result["contenders"]["manual"]
        assert manual["saved"] == winner
        if winner == "manual":
            assert manual["code"] == 0 and manual["result"] == "applied"
        else:
            assert manual["code"] == 3 and manual["error"] == "conflict"
        mixed = winner == "mixed"
        active, generation = ("seed", 1) if mixed else (winner, 2)
        state(s, active, winner, generation)
        probe("A" if mixed else "B")
        held()
        stamp = identity(r.state)
        repeat = r.call("apply", requests[winner], code=5 if mixed else 0)
        assert repeat["result"] == ("restart_required" if mixed else "noop")
        state(repeat, active, winner, generation)
        result["applyReplay"] = [stamp, identity(r.state)]
        assert result["applyReplay"][0] == result["applyReplay"][1]
        if mixed:
            command = dict(command="discard", base="seed", revision="mixed")
            active, generation = "seed", 1
        else:
            command = dict(command="rollback", base=winner, revision="undo")
            active, generation = "undo", 3
        result["lost"] = dict(command, droppedBytes=lose_response(r, command))
        reversed_state = status(r, 6)
        assert reversed_state["result"] == ("discarded" if mixed else "applied")
        state(reversed_state, active, active, generation)
        probe("A")
        held()
        stamp = identity(r.state)
        repeat = lab.frame(r, dict(command, ipc=1))
        assert repeat["result"] == "noop"
        state(repeat, active, active, generation)
        result["undoReplay"] = [stamp, identity(r.state)]
        assert result["undoReplay"][0] == result["undoReplay"][1]
        r.write(cfg("watched", active, "B"))
        watched = status(r, 8)
        assert watched["result"] == "applied"
        state(watched, "watched", "watched", generation+1)
        probe("B")
        held()
        old.close()
        final = cfg("committed", "watched", "A")
        result["finalDroppedBytes"] = lose_response(r, dict(command="apply", config=final))
        r.process.kill()
        result["killed"] = r.process.wait(timeout=10)
        assert result["killed"] != 0
        stamp = identity(r.state)
        # Leave the stale manifest on disk. The journal must win on startup.
        prior = (start["pid"], start["started"])
        start = r.start("-watch")
        assert (start["pid"], start["started"]) != prior
        assert start["active"] == start["saved"] == "committed" and not start.get("pending")
        # Generation numbers are local to one engine. The revision is durable.
        assert start["generation"] == 1, start
        probe("A")
        replay = r.call("apply", final)
        assert replay["result"] == "noop"
        state(replay, "committed", "committed", 1)
        result["restartReplay"] = [stamp, identity(r.state)]
        assert result["restartReplay"][0] == result["restartReplay"][1]
        assert len(events) == 5 and events[0] == ("A", "TCP", target)
        result.update(receivers=[e[0] for e in events], pipeWaits=r.pipe_waits)
        r.stop()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    with options.output.open("x", encoding="utf-8") as stream:
        for n, order in enumerate(["watch", "manual", "mixed", "race", "race", "race"], 1):
            record = dict(order=order, trial=n, platform=platform.platform(), binary=sha(options.binary),
                          harness=sha(Path(__file__)), result="FAIL")
            try:
                run(options.binary, order, record)
                record["result"] = "PASS"
            finally:
                stream.write(json.dumps(record)+"\n")
                stream.flush()
            print(n, order, record["winner"], record["firstExits"], record["result"], flush=True)
