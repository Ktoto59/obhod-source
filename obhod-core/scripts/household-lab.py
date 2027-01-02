#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise a single immutable full build in a private Linux PID and network namespace."""
import argparse
import collections
import contextlib
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import traceback

from accept import LO, Runner, associate, decode, endpoint, exact, exchange, port, socks
from benchmark import Listener, PROBE, TARGET, UDPDNS, dns
from benchstats import sample

spec = importlib.util.spec_from_file_location("lab", Path(__file__).with_name("resource-lab.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
clock = time.monotonic
BLOCK = (LO, 18091)
CONTROL = (LO, 18092)
CHUNK = bytes(range(256)) * 128


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


class Receiver(socketserver.BaseRequestHandler):
    def handle(self):
        s, srv = self.request, self.server
        marker = srv.mark.encode()
        s.settimeout(90)
        if srv.mark == "D":
            srv.arrivals.append("D")
            s.sendall(marker)
            return
        v, size = exact(s, 2)
        assert v == 5 and 0 in exact(s, size)
        s.sendall(b"\5\0")
        v, cmd, _ = exact(s, 3)
        kind = exact(s, 1)
        if kind == b"\4":
            raw = exact(s, 18)
            addr = (socket.inet_ntop(socket.AF_INET6, raw[:16]), int.from_bytes(raw[16:], "big"))
        else:
            addr = decode(kind + exact(s, 6))
        assert v == 5
        if cmd == 3:
            assert addr[0] in ("0.0.0.0","::",LO), addr
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((LO, 0))
                s.sendall(b"\5\0\0" + endpoint(udp.getsockname()))
                while True:
                    ready = select.select([s, udp], [], [], 25)[0]
                    if not ready or s in ready:
                        return
                    data, peer = udp.recvfrom(4096)
                    assert data[:10] == b"\0\0\0" + endpoint(TARGET)
                    udp.sendto(data[:10] + marker + data[10:], peer)
        assert cmd == 1
        if addr != PROBE:
            assert addr == TARGET
            srv.arrivals.append(srv.mark)
        else:
            with srv.lock:
                srv.attempts += 1
        if srv.offline:
            s.sendall(b"\5\5\0" + endpoint(srv.server_address))
            return
        s.sendall(b"\5\0\0" + endpoint(srv.server_address))
        if addr == PROBE:
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 8192:
                part = s.recv(2048)
                assert part
                data += part
            with srv.lock:
                srv.probes += 1
            s.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return
        s.sendall(marker)
        while data := s.recv(65536):
            s.sendall(data)


def group_stats(directory):
    def numbers(file):
        return {k: int(v) for k, v in (s.split() for s in (directory / file).read_text().splitlines())}
    stat = numbers("memory.stat")
    return dict(current=int((directory / "memory.current").read_text()),
                events=numbers("memory.events"),
                **{k: stat.get(k) for k in ("file", "anon", "sock", "slab", "kernel")})


class Soak:
    def __init__(self, args, group, output):
        self.args, self.group, self.output = args, group, output
        self.cycle = self.revision = self.n = 0
        self.clock = clock()
        self.totals = collections.Counter()
        self.arrivals = collections.deque(maxlen=512)
        self.peers, self.files, self.errors = {}, {}, []
        self.done = False
        self.exits = []
        self.last_sample = 0

    def record(self, event, **info):
        self.n += 1
        print(json.dumps(dict(event=event, seq=self.n, utc=utc(), elapsed=round(clock()-self.clock, 4),
                              cycle=self.cycle, revision=self.revision, **info)), file=self.output, flush=True)

    def listen(self, stack, label, addr):
        server = stack.enter_context(Listener(addr, Receiver))
        server.mark, server.offline, server.probes = label, False, 0
        server.lock, server.attempts = threading.Lock(), 0
        server.arrivals = self.arrivals
        server.handle_error = lambda *_: self.errors.append(traceback.format_exc(limit=2))
        threading.Thread(target=server.serve_forever, args=(.1,), daemon=True).start()
        stack.callback(server.shutdown)
        return server

    def lists(self, update=None):
        for i in range(9) if update is None else [update]:
            names = [f"x{j:06d}.synthetic.test" for j in range(i, 100000, 9)]
            names[-1] = f"item-{self.cycle}-{i}.synthetic.test"
            rules = [dict(domain_suffix=names)]
            if i == 0:
                rules.append(dict(ip_cidr=[LO+"/32"]))
            raw = json.dumps(dict(version=3, rules=rules), separators=(",", ":")).encode()
            path = self.runner.folder/f"l{i}.json"
            tmp = path.with_suffix(".stage")
            tmp.write_bytes(raw)
            os.replace(tmp, path)
            self.files[i] = dict(id=f"l{i}", path=str(path), sha256=sha(raw), format="source")
        self.record("lists", updated=update, sha256=[v["sha256"] for v in self.files.values()])

    def document(self, rev):
        nodes = [dict(id=label, type="socks5", server=LO, port=peer.server_address[1])
                 for label, peer in self.peers.items()]
        nodes.extend(dict(nodes[0], id=f"n{j}") for j in range(19))
        up = [dict(protocol="udp", server=LO, port=self.provider)]
        return dict(schema=1, revision=f"r{rev}", base=f"r{rev-1}" if rev else "",
                    listen="%s:%d" % self.proxy, final="block", nodes=nodes, lists=list(self.files.values()),
                    groups=[dict(id="health", members=[n["id"] for n in nodes], selected="A",
                                 url="http://%s:%d/probe" % PROBE, interval="5m", tolerance=50)],
                    dns=dict(listen="%s:%d" % self.stub, direct=up, proxy=up),
                    rules=[dict(id="blocked", ports=[BLOCK[1]], target="block"),
                           dict(id="control", ports=[CONTROL[1]], target="direct"),
                           dict(id="dns", domains=["query.test"], target="direct"),
                           dict(id="route", lists=[x["id"] for x in self.files.values()], target="AB"[rev%2])])

    def open_flow(self, stack, address=TARGET):
        expected = "D" if address == CONTROL else "AB"[self.revision%2]
        self.arrivals.clear()
        conn, _ = socks(self.proxy, address)
        stack.enter_context(conn)
        actual = exact(conn, 1).decode()
        self.record("connect", expected=expected, actual=actual, receiver=list(self.arrivals))
        assert actual == expected and list(self.arrivals) == [expected]
        self.totals["tcp"] += 1
        return conn

    def change(self):
        start = clock()
        revision = self.revision + 1
        res = lab.frame(self.runner, dict(ipc=1, command="apply", config=self.document(revision)))
        self.record("apply", to=revision, ackMs=(clock()-start)*1000, result=res["result"],
                    error=res.get("error"), active=res.get("active"), generation=res.get("generation"))
        assert res["result"] == "applied" and res["active"] == res["saved"] == f"r{revision}"
        assert res["generation"] == revision+1
        self.revision = revision
        with contextlib.ExitStack() as stack:
            self.open_flow(stack)
        self.totals["applied"] += 1

    def check_paths(self):
        with contextlib.ExitStack() as stack:
            self.open_flow(stack, CONTROL)
            self.arrivals.clear()
            socks(self.proxy, BLOCK, deny=True)
            assert not self.arrivals
            label = "AB"[self.revision%2]
            self.peers[label].offline = True
            try:
                socks(self.proxy, TARGET, deny=True)
                assert list(self.arrivals) == [label]
            finally:
                self.peers[label].offline = False
            self.open_flow(stack)
        self.totals["outages"] += 1
        self.record("outage-recovered", exit=label)

    def sample(self, phase, idle=False):
        p = self.runner.process
        status = lab.frame(self.runner, dict(ipc=1, command="status", metrics=True, settled=True))
        proc = Path("/proc")/str(p.pid)
        match = re.search(r"^Pss:\s+(\d+)", (proc/"smaps_rollup").read_text(), re.M)
        available = int(re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())[1])
        cg, go = group_stats(self.group), status["metrics"]
        self.record("sample", phase=phase, proc=sample(p), pssKiB=int(match[1]) if match else None,
                    hostAvailableKiB=available, cgroup=cg, go=go, pid=status["pid"], started=status["started"],
                    active=status["active"], tcp=status["tcp"], udp=status["udp"], old=status["oldFlows"],
                    probes=sum(v.probes for v in self.peers.values()),
                    attempts=sum(v.attempts for v in self.peers.values()), totals=self.totals.copy())
        self.last_sample = clock()
        assert not self.errors, self.errors[:2]
        assert status["pid"] == p.pid and status["started"] == self.started["started"]
        assert status["active"] == status["saved"] == f"r{self.revision}"
        assert cg["events"]["oom"] == cg["events"]["oom_kill"] == 0
        if idle:
            assert status["tcp"] == status["udp"] == status["oldFlows"] == 0
            assert go["oldGenerations"] == go["heldOutbounds"] == 0
            assert go["probeTimers"] == 1
        return status

    def stopping(self):
        return (self.done or clock() >= self.deadline or
                (self.args.until is not None and time.time() >= self.args.until) or
                (self.args.out/"STOP").is_file())

    def pause(self):
        return (self.args.out/"QUIET").is_file()

    def heartbeat(self, connections, checks, blocks):
        for i, conn in enumerate(connections):
            msg = f"{self.cycle}/{self.n}/{i}".encode()
            conn.sendall(msg)
            assert exact(conn, len(msg)) == msg
        for j in range(blocks):
            i = j % 4
            connections[i].sendall(CHUNK)
            body = exact(connections[i], len(CHUNK))
            assert body == CHUNK
            checks[i].update(body)
        self.totals["usefulBytes"] += blocks * len(CHUNK)
        for i in range(12):
            assert dns.lookup(self.stub, f"x{i}-c{self.cycle}.query.test", tcp=i == 0) == "192.0.2.7"
            self.totals["dns"] += 1

    def activity(self):
        with contextlib.ExitStack() as stack:
            sockets, checks = [], [hashlib.sha256() for _ in range(4)]
            # Four cohorts with separately chosen routes. Exact saved IDs must
            # survive the next list replacement while all of them are open.
            for i in range(4):
                sockets.append(self.open_flow(stack))
                if i < 3:
                    self.change()
            r = self.sample("retained")
            assert r["metrics"]["oldGenerations"] == 3
            self.lists(self.cycle % 9)
            self.change()
            self.check_paths()
            ticks = blocks = 0
            expected = hashlib.sha256()
            for level, chunks in ((47, 8), (75, 32), (132, 528)):
                if self.stopping() or self.pause():
                    break
                while len(sockets) < level:
                    sockets.append(self.open_flow(stack))
                udp = []
                if level == 132:
                    for _ in range(26):
                        conn = associate(stack, self.proxy)
                        exchange(conn, TARGET, "AB"[self.revision%2])
                        udp.append(conn)
                    self.totals["udp"] += len(udp)
                    self.change()
                for n in range(1 if self.args.pilot else 6):
                    before = clock()
                    self.heartbeat(sockets, checks, chunks)
                    ticks += 1
                    assert chunks % 4 == 0
                    blocks += chunks
                    for _ in range(chunks // 4):
                        expected.update(CHUNK)
                    for conn in udp:
                        exchange(conn, TARGET, "AB"[(self.revision-1)%2])
                    self.totals["udp"] += len(udp)
                    r = self.sample(f"tcp-{level}")
                    assert r["tcp"] >= level and r["udp"] == len(udp)
                    if self.pause() or self.stopping():
                        break
                    if not self.args.pilot:
                        time.sleep(max(0, before + 10 - clock()))
            digests = [h.hexdigest() for h in checks]
            self.record("cohorts", digests=digests, expected=expected.hexdigest(), ticks=ticks,
                        bytesEach=blocks*len(CHUNK)//4)
            assert digests == [expected.hexdigest()]*4

    def idle(self):
        time.sleep(2)
        self.sample("released", idle=True)
        end = clock() + (2 if self.args.pilot else 150)
        while not self.stopping() and (clock() < end or self.pause()):
            self.sample("quiet" if self.pause() else "idle", idle=True)
            time.sleep(min(15, max(0, self.deadline-clock()), max(.1, end-clock()) if not self.pause() else 15))

    def run(self, stack):
        target = self.args.binary.resolve()
        self.sha = sha(target.read_bytes())
        assert self.sha == (target.parent/"SHA256SUMS").read_text().split()[0]
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.runner = Runner(target, work)
        self.peers = {x: self.listen(stack, x, (LO, 0)) for x in "AB"}
        for addr in (CONTROL, TARGET, BLOCK):
            self.listen(stack, "D", addr)
        provider = stack.enter_context(socketserver.UDPServer((LO, 0), UDPDNS))
        threading.Thread(target=provider.serve_forever, args=(.1,), daemon=True).start()
        stack.callback(provider.shutdown)
        self.provider = provider.server_address[1]
        self.proxy, self.stub = (LO, port()), (LO, port())
        while self.stub == self.proxy:
            self.stub = (LO, port())
        self.lists()
        self.runner.write(self.document(0))
        cmd = self.runner.command
        self.runner.command = ["sh", "-ec", 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"', "_",
                               str(self.group), *cmd]
        self.start = clock()
        self.wall_start = time.time()
        self.started = self.runner.start()
        self.runner.command = cmd
        p = self.runner.process
        self.deadline = self.start + self.args.seconds
        if self.args.until:
            self.deadline = min(self.deadline, self.start + self.args.until - time.time())
        self.record("start", pid=p.pid, started=self.started["started"], sha256=self.sha,
                    harness=sha(Path(__file__).read_bytes()), config=sha(self.runner.file.read_bytes()),
                    os=list(os.uname())[::2], gomaxprocs=os.environ.get("GOMAXPROCS"),
                    maxSeconds=self.args.seconds, until=self.args.until, cpus=sorted(os.sched_getaffinity(p.pid)),
                    limit=int((self.group/"memory.max").read_text()), version=json.loads(
                        subprocess.check_output([str(target), "version"], timeout=10)))
        try:
            self.sample("startup")
            while not self.stopping():
                if not self.pause():
                    self.cycle += 1
                    self.activity()
                self.idle()
                if self.args.pilot:
                    break
            self.sample("final", idle=True)
            assert self.sha == sha(target.read_bytes())
            assert self.cycle and self.totals["outages"] == self.cycle
        finally:
            live = clock() - self.start
            try:
                self.runner.stop()
                assert p.returncode == 0
            finally:
                self.exits.append(dict(pid=p.pid, exit=p.returncode, elapsedSec=round(live, 4),
                                       wallSec=round(time.time()-self.wall_start, 4)))
                self.record("exit", **self.exits[-1], cgroup=group_stats(self.group))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--seconds", type=int, default=86400)
    parser.add_argument("--until", type=int, help="finish at this UTC epoch even if the target is longer")
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    if (os.getpid() != 1 or os.name != "posix" or not __debug__ or not 1 <= args.seconds <= 72*3600
            or Path("/proc/self/cgroup").read_text().strip() != "0::/"):
        raise RuntimeError("use unshare -m -n -p -f --mount-proc in the lab, with assertions enabled")
    args.out.mkdir(parents=True, exist_ok=False)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    assert set(os.listdir("/sys/class/net")) == {"lo"} or set(socket.if_nameindex()) == {(1, "lo")}
    base = Path(tempfile.mkdtemp(prefix="obhod-home-", dir="/sys/fs/cgroup"))
    with (args.out/"events.jsonl").open("x") as f:
        experiment = Soak(args, base, f)
        def finish(*_):
            experiment.done = True
        for signum in (signal.SIGTERM, signal.SIGINT):
            signal.signal(signum, finish)
        result = "FAIL"
        try:
            (base/"memory.max").write_text(str(192 << 20))
            if (base/"memory.swap.max").exists():
                (base/"memory.swap.max").write_text("0")
            with contextlib.ExitStack() as stack:
                experiment.run(stack)
            result = "PASS"
        except BaseException:
            experiment.record("failure", reason=traceback.format_exc(limit=5), receivers=experiment.errors[:3])
            raise
        finally:
            info = dict(result=result, sha256=getattr(experiment, "sha", None), totals=experiment.totals,
                        pilot=args.pilot, stopped=experiment.done or (args.out/"STOP").exists(),
                        exits=experiment.exits, cycles=experiment.cycle,
                        timeGoal=result == "PASS" and not args.pilot and experiment.exits[-1]["elapsedSec"] >= 86400)
            (args.out/"result.json").write_text(json.dumps(info, indent=2)+"\n")
            print(json.dumps(info), flush=True)
            base.rmdir()


if __name__ == "__main__":
    main()
