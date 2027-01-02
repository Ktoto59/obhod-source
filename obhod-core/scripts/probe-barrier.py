#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check saves inside a wave, including the schedule measured from completion."""
import argparse
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import secrets
import tempfile
import threading
import time
import traceback

from accept import LO, Runner, download, port
from benchmark import Listener, PROBE, Receiver, TARGET, clock

spec = importlib.util.spec_from_file_location("lab", Path(__file__).with_name("resource-lab.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class Arrivals(list):
    """Receiver appends to this log before sending its HTTP response."""
    def __init__(self):
        super().__init__()
        self.mu = threading.Lock()
        self.busy = threading.Event()
        self.release = threading.Event()
        self.expired = threading.Event()

    def append(self, entry):
        with self.mu:
            super().append(entry)
            if len(self) == 4:
                self.busy.set()
        if not self.release.wait(5):
            self.expired.set()


def run(args, stats):
    with contextlib.ExitStack() as stack:
        arrivals = Arrivals()
        identity = secrets.token_hex(12)
        exits, received = {}, []
        for name in "AB":
            server = stack.enter_context(Listener((LO, 0), Receiver))
            server.name, server.probes = name, received
            server.identity, server.identities = identity.encode(), arrivals
            exits[name] = server.server_address[1]
            threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
            stack.callback(server.shutdown)
        runner = Runner(args.binary, stack.enter_context(tempfile.TemporaryDirectory()))
        runner.pipe_waits = 0
        stack.callback(runner.stop)
        stack.callback(arrivals.release.set)
        nodes = [dict(id=f"n{i}", type="socks5", server=LO, port=exits["AB"[i%2]],
                      username=f"n{i}", password=identity) for i in range(50)]
        labels = [node["id"] for node in nodes]
        proxy = LO, port()

        def config(i):
            return dict(schema=1, revision=f"r{i}", base=f"r{i-1}" if i else "", listen="%s:%d" % proxy,
                        nodes=nodes, final="block", groups=[dict(id="g", members=labels, selected="n0",
                        url="http://%s:%d/probe" % PROBE, interval="5m", tolerance=50)],
                        rules=[dict(id="loop", cidrs=[LO+"/32"], target=labels[i%2])])

        def status():
            res = lab.frame(runner, dict(ipc=1, command="status", metrics=True))
            assert res["pid"] == stats["pid"] and res["started"] == stats["started"]
            assert res["metrics"]["probeTimers"] == 1
            return res

        runner.write(config(0))
        zero = clock()
        first = runner.start()
        stats.update(pid=first["pid"], started=first["started"], applies=[], waves=[])
        try:
            assert arrivals.busy.wait(3), "first four probes not received"
            for i in range(1, 21):
                assert len(arrivals) == 4 and not received
                res = lab.frame(runner, dict(ipc=1, command="apply", config=config(i)))
                assert res["result"] == "applied" and res["active"] == f"r{i}" and res["generation"] == i+1
                download(proxy, TARGET, "AB"[i%2])
                stats["applies"].append(dict(sec=clock()-zero, generation=res["generation"],
                                             revision=res["active"], exit="AB"[i%2], inFlight=len(arrivals)))
            stats["released"] = clock()-zero
            assert not arrivals.expired.is_set() and not received and len(arrivals) == 4
            arrivals.release.set()
            completed, checked = zero, ""
            for wave in range(1 if args.pilot else 3):
                last = 50*(wave+1)
                expected = completed + (300 if wave else 0)
                while len(arrivals) < last:
                    assert clock() < expected + 12 and runner.process.poll() is None
                    time.sleep(.05 if clock() >= expected-1 else 1)
                while True:
                    result = status()
                    group = result["groups"]["g"]
                    if group.get("checked", "") != checked:
                        break
                    assert clock() < expected + 12
                    time.sleep(.01)
                records = sorted(arrivals)[last-50:last]
                observed = records[0][0]-completed
                completed = clock()
                checked = group["checked"]
                stats["waves"].append(dict(wave=wave+1, afterPriorStatus=observed,
                                           statusSec=completed-zero, checked=checked, delays=group["delayMs"],
                                           metrics=result["metrics"]))
                assert result["active"] == "r20" and result["generation"] == 21
                assert sorted(n for _, n in records) == sorted(labels)
                assert sorted(group["delayMs"]) == sorted(labels) and min(group["delayMs"].values()) >= 0
                assert len(arrivals) == len(received) == last
                assert not wave or 298.5 < observed < 302, ("shifted schedule", observed)
                print(wave+1, len(arrivals), observed, flush=True)
            time.sleep(2)
            assert len(arrivals) == len(received) == last
            runner.stop()
            stats.update(exit=runner.process.returncode, pipeWaits=runner.pipe_waits)
        finally:
            stats["arrivals"] = [(at-zero, label) for at, label in sorted(arrivals)]
            stats["responses"] = len(received)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    stats = dict(result="FAIL", pilot=args.pilot, intervalSec=300,
                 sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest())
    try:
        run(args, stats)
        stats["result"] = "PASS"
    except BaseException:
        stats["failure"] = traceback.format_exc(limit=4)
        raise
    finally:
        args.output.write_text(json.dumps(stats, indent=2)+"\n")


if __name__ == "__main__":
    main()
