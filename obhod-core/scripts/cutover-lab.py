#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Route correctness across 100 saves. The receiver can hold a dial before ACK."""
import argparse
import contextlib
import hashlib
import http.client
import json
from pathlib import Path
import platform
import tempfile
import threading
import time
import traceback

from accept import DATA, LO, Direct, Exit, Runner, associate, download, exchange, port, serve, socks


class ReceiverLog(list):
    def __init__(self):
        super().__init__()
        self.blocked = threading.Event()
        self.release = threading.Event()
        self.timeout = False

    def append(self, item):
        super().append([*item, time.perf_counter()])
        if item[2][1] == 17003:
            self.blocked.set()
            if not self.release.wait(8):
                self.timeout = True


def run(args, report):
    with contextlib.ExitStack() as stack:
        runner = Runner(args.binary, stack.enter_context(tempfile.TemporaryDirectory()))
        events = report["receipts"] = ReceiverLog()
        gate, stop = threading.Event(), threading.Event()
        direct = serve(stack, Direct, "direct", events, gate)
        denied = serve(stack, Direct, "direct", events, gate)
        exits = [serve(stack, Exit, n, events, gate) for n in "AB"]
        nodes = [dict(id=n, type="socks5", server=LO, port=p) for n, (_, p) in zip("AB", exits)]
        proxy = LO, port()
        held, first, midway, bg, udp = [(LO, 17001+j) for j in range(5)]

        def config(i):
            return dict(schema=1, revision=f"r{i}", base=f"r{i-1}" if i else "", listen="%s:%d" % proxy,
                        nodes=nodes, final="block", groups=[dict(id="g", members=list("AB"), selected="AB"[i%2])],
                        rules=[dict(id="control", ports=[direct[1]], target="direct"),
                               dict(id="loop", cidrs=[LO+"/32"], ports=list(range(17001, 17006)), target="g")])

        def timed_request(target, output):
            start = time.perf_counter()
            try:
                conn, _ = socks(proxy, target)
                with conn:
                    conn.sendall(b"GET / HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")
                    with http.client.HTTPResponse(conn) as resp:
                        resp.begin()
                        allowed = ("A",) if target == midway else ("A", "B")
                        assert resp.getheader("X-Exit") in allowed
                        assert resp.read() == resp.getheader("X-Exit").encode()
                outcome = "ok"
            except Exception as e:
                outcome = type(e).__name__
            output.append((start, time.perf_counter(), outcome))

        def noise():
            while not stop.is_set():
                timed_request(bg, report["background"])
                stop.wait(.05)

        runner.write(config(0))
        stack.callback(runner.stop)
        opened = runner.start()
        stack.callback(gate.set)
        stack.callback(events.release.set)
        report.update(pid=opened["pid"], started=opened["started"], background=[], decisions=[], sha256=[])
        download(proxy, direct, "direct")
        socks(proxy, denied, deny=True)
        assert len(events) == 1 and events[0][0] == "direct"
        slow = [download(proxy, held, "A", slow=True) for _ in range(4)]
        for conn, reply, _ in slow:
            stack.callback(conn.close)
            stack.callback(reply.close)
        session = stack.enter_context(contextlib.ExitStack())
        old_udp = associate(session, proxy)
        exchange(old_udp, udp, "A")
        load = threading.Thread(target=noise, daemon=True)
        load.start()
        stack.callback(load.join, 8)
        stack.callback(stop.set)
        for i in range(1, 101):
            prior, task = [], None
            if i % 10 == 1:
                events.release.clear()
                events.blocked.clear()
                task = threading.Thread(target=timed_request, args=(midway, prior), daemon=True)
                task.start()
                assert events.blocked.wait(4), "missing receiver barrier"
            new = "AB"[i%2]
            begin = time.perf_counter()
            res = runner.call("apply", config(i))
            ack = time.perf_counter()
            assert res["result"] == "applied" and res["active"] == res["saved"] == f"r{i}"
            assert res["pid"] == opened["pid"] and res["started"] == opened["started"]
            assert res["generation"] == i+1 and res["oldFlows"] >= 5
            download(proxy, first, new)
            ready = time.perf_counter()
            with contextlib.ExitStack() as tmp:
                exchange(associate(tmp, proxy), udp, new)
            exchange(old_udp, udp, "A")
            if task:
                events.release.set()
                task.join(8)
                assert not task.is_alive() and len(prior) == 1 and prior[0][2] == "ok"
                assert prior[0][0] < begin < ack < prior[0][1] and not events.timeout
            report["decisions"].append(dict(i=i, begin=begin, ack=ack, ready=ready, prior=prior,
                                            revision=res["active"], exit=new, old=res["oldFlows"]))
            time.sleep(.05)
        stop.set()
        load.join(8)
        assert not load.is_alive()
        gate.set()
        for conn, reply, chunk in slow:
            digest = hashlib.sha256(chunk + reply.read()).hexdigest()
            assert digest == hashlib.sha256(DATA).hexdigest()
            report["sha256"].append(digest)
            reply.close()
            conn.close()
        session.close()
        time.sleep(1)
        drained = runner.call("status", args=("-metrics",))
        assert drained["tcp"] == drained["udp"] == drained["oldFlows"] == 0
        assert drained["metrics"]["oldGenerations"] == drained["metrics"]["heldOutbounds"] == 0
        report["drained"] = drained["metrics"]
        assert [r[0] for r in events if r[2] == held] == ["A"]*4
        assert [r[0] for r in events if r[2] == first] == list("BA")*50
        assert [r[0] for r in events if r[2] == midway] == ["A"]*10
        assert [r[0] for r in events if r[2] == udp] == ["A"] + [x for x in "BA"*50 for x in (x, "A")]
        assert all(r[2] != denied for r in events)
        observed = [r for r in events if r[2] == bg]
        assert len(observed) == len(report["background"]) and observed
        overlap = 0
        for (start, finish, result), (name, _, _, received) in zip(report["background"], observed):
            assert result == "ok" and start <= received <= finish
            earliest = sum(d["ack"] <= start for d in report["decisions"])
            latest = sum(d["begin"] <= received for d in report["decisions"])
            overlap += earliest != latest
            assert name in {"AB"[k%2] for k in range(earliest, latest+1)}
        report["overlapping"] = overlap
        runner.stop()
        report["exit"] = runner.process.returncode


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    report = dict(result="FAIL", platform=platform.platform(), binary=hashlib.sha256(args.binary.read_bytes()).hexdigest())
    try:
        run(args, report)
        report["result"] = "PASS"
    except BaseException:
        report["failure"] = traceback.format_exc(limit=5)
        raise
    finally:
        args.output.write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    main()
