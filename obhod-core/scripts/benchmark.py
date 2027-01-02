#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Local comparison of independently started Native and legacy binaries.

All upstreams, probe targets and receivers are confined to loopback. No proxy or
route is installed. System counters always refer to the child, not the harness.
"""
import argparse
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import pathlib
import platform
import secrets
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import traceback

from accept import LO, DATA, Runner, exact, endpoint, socks, associate, port
from benchstats import HOST_CLOCK, host_clock, legacy_metrics, percentiles, sample

spec = importlib.util.spec_from_file_location("dns_lab", pathlib.Path(__file__).with_name("dns-lab.py"))
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)
clock = time.perf_counter
BULK = DATA * 8
BULK_HASH = hashlib.sha256(BULK).hexdigest()
TARGET, PROBE, TOUCH = ("127.0.0.1", 18088), ("127.0.0.1", 18089), ("127.0.0.1", 18090)


def elapsed(t0):
    # The same source must timestamp both sides of every interval.
    return round((clock()-t0)*1000, 4)


class Receiver(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(45)
        try:
            self.exchange(sock)
        except (OSError, EOFError):
            # Restarted legacy child drops its active sockets. The client
            # checks completeness and counts dropped connections separately.
            pass

    def exchange(self, sock):
        ver, n = exact(sock, 2)
        methods = exact(sock, n)
        assert ver == 5
        if self.server.identity:
            assert 2 in methods
            sock.sendall(b"\5\2")
            assert exact(sock, 1) == b"\1"
            label = exact(sock,exact(sock,1)[0]).decode("ascii")
            assert exact(sock,exact(sock,1)[0]) == self.server.identity
            sock.sendall(b"\1\0")
        else:
            assert 0 in methods
            sock.sendall(b"\5\0")
        version, cmd, _, kind = exact(sock, 4)
        assert version == 5
        if kind == 3:
            exact(sock, exact(sock, 1)[0])
        else:
            exact(sock, {1: 4, 4: 16}[kind])
        dest = int.from_bytes(exact(sock, 2), "big")
        name = self.server.name.encode()
        if cmd == 3:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((LO, 0))
                sock.sendall(b"\5\0\0" + endpoint(udp.getsockname()))
                while True:
                    ready = select.select([sock, udp], [], [], 40)[0]
                    if not ready or sock in ready:
                        return
                    data, source = udp.recvfrom(4096)
                    assert data[:10] == b"\0\0\0" + endpoint(TARGET)
                    udp.sendto(data[:10]+name+data[10:], source)
            return
        assert cmd == 1
        sock.sendall(b"\5\0\0" + endpoint(self.server.server_address))
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = sock.recv(4096)
            if not chunk:
                return
            data += chunk
        if dest == PROBE[1]:
            when = clock()
            if self.server.identity:
                self.server.identities.append((when,label))
            self.server.probes.append(when)
            sock.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return
        observe = getattr(self.server, "observe", None)
        if observe is not None:
            observe(self.server.name, dest, data.split(b"\r\n", 1)[0])
        slow = b" /hold " in data
        payload = BULK if slow or b" /bulk " in data else name
        sock.sendall(b"HTTP/1.1 200 OK\r\nX-Exit: " + name + b"\r\nContent-Length: "
                     + str(len(payload)).encode() + b"\r\nConnection: close\r\n\r\n")
        if slow:
            for i in range(0, len(payload), 65536):
                sock.sendall(payload[i:i+65536])
                if self.server.release.wait(0.25):
                    sock.sendall(payload[i+65536:])
                    break
        else:
            sock.sendall(payload)


class UDPDNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(dns.answer(data), self.client_address)


class Listener(socketserver.ThreadingTCPServer):
    request_queue_size = 256
    daemon_threads = True


class Lab:
    def __init__(self, stack, binary, name, args, *, identify=False):
        self.name, self.args = name, args
        self.binary = str(pathlib.Path(binary).resolve(strict=True))
        self.native = name.startswith("native")
        self.folder = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.runner = Runner(self.binary, self.folder)
        self.probes, self.samples, self.audit = [], [], []
        self.identity = secrets.token_hex(12).encode() if identify else None
        self.identities = []
        self.ready = threading.Event()
        self.exit = {}
        for letter in ("A", "B"):
            server = stack.enter_context(Listener((LO, 0), Receiver))
            server.name, server.probes, server.release = letter, self.probes, self.ready
            server.identity, server.identities = self.identity, self.identities
            self.exit[letter] = server.server_address[1]
            threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
            stack.callback(server.shutdown)
        provider = stack.enter_context(socketserver.UDPServer((LO, 0), UDPDNS))
        threading.Thread(target=provider.serve_forever, args=(0.02,), daemon=True).start()
        stack.callback(provider.shutdown)
        self.upstream = provider.server_address[1]
        self.proxy, self.stub, self.debug = (LO, port()), (LO, port()), port()
        self.listfile = self.folder/"sites.json"
        self.revision = 0
        self.child = None
        self.origin = clock()
        self.cpu_base = 0
        self.stopped = []
        self.diagnostics = stack.enter_context(tempfile.TemporaryFile())
        self.nodes = ["A", "B"] + ["N%02d" % k for k in range(2, 50)]
        self.start_after = 0
        self.early = []
        stack.callback(self.stop)
        stack.callback(self.ready.set)

    def write_list(self, n, include):
        rules = [dict(domain_suffix=["x%06d.bench.test" % i for i in range(n)])]
        # Matching the first rule is exercised by a domain request as well.
        if include:
            rules.append(dict(ip_cidr=["127.0.0.1/32"]))
        raw = json.dumps(dict(version=3, rules=rules), separators=(",", ":")).encode()
        temp = self.folder/"stage.json"
        temp.write_bytes(raw)
        os.replace(temp, self.listfile)
        self.digest = hashlib.sha256(raw).hexdigest()
        return {"count": n, "bytes": len(raw), "sha256": self.digest}

    def config(self, active):
        health = "http://%s:%d/probe" % PROBE
        def receiver(node):
            return self.exit["B" if node == "B" else "A"]
        def identity(node):
            # Only the separate five-minute test uses per-member labels.
            return dict(username=node,password=self.identity.decode()) if self.identity else {}
        if self.native:
            up = [dict(protocol="udp", server=LO, port=self.upstream)]
            return dict(schema=1, revision=f"rev{self.revision+1}", base=f"rev{self.revision}" if self.revision else "",
                        listen="%s:%d" % self.proxy, final="B", limits=dict(memoryMiB=256),
                        nodes=[dict(id=n, type="socks5", server=LO, port=receiver(n), **identity(n)) for n in self.nodes],
                        groups=[dict(id="health", members=self.nodes, selected="A", url=health, interval="5m", tolerance=50)],
                        lists=[dict(id="sites", path=str(self.listfile), format="source", sha256=self.digest)],
                        dns=dict(listen="%s:%d" % self.stub, direct=up, proxy=up),
                        rules=[dict(id="resolver", domains=["dns.bench.test"], target="direct"),
                               dict(id="touch", ports=[TOUCH[1]], target="health"),
                               dict(id="sites", lists=["sites"], target=active)])
        out = [dict(type="socks", tag=n, server=LO, server_port=receiver(n), version="5", **identity(n)) for n in self.nodes]
        out += [dict(type="urltest", tag="health", outbounds=self.nodes, url=health, interval="5m", tolerance=50),
                dict(type="direct", tag="plain")]
        return dict(log=dict(level=os.getenv("OBHOD_BENCH_LOG","error")),
                    experimental=dict(debug=dict(listen=f"{LO}:{self.debug}")),
                    dns=dict(servers=[dict(type="udp", tag="bench", server=LO, server_port=self.upstream)],
                             disable_cache=True, final="bench"),
                    inbounds=[dict(type="mixed", tag="mixed", listen=LO, listen_port=self.proxy[1]),
                              dict(type="direct", tag="dns", listen=LO, listen_port=self.stub[1])],
                    outbounds=out,
                    route=dict(final="B", rule_set=[dict(type="local", tag="sites", format="source", path=str(self.listfile))],
                               rules=[dict(inbound=["dns"], action="hijack-dns"),
                                      dict(domain_suffix=["dns.bench.test"], action="route", outbound="plain"),
                                      dict(port=[TOUCH[1]], action="route", outbound="health"),
                                      dict(rule_set=["sites"], action="route", outbound=active)]))

    def request(self, expected=None, path="/", dest=TARGET):
        if isinstance(dest[0], str) and dest[0].endswith(".test"):
            sock = socket.create_connection(self.proxy, 6)
            sock.sendall(b"\x05\x01\x00")
            assert exact(sock, 2) == b"\x05\x00"
            host = dest[0].encode()
            sock.sendall(b"\x05\x01\x00\x03"+bytes([len(host)])+host+struct.pack("!H", dest[1]))
            _, result, _, kind = exact(sock, 4)
            assert result == 0
            exact(sock, (4 if kind == 1 else 16) + 2)
        else:
            sock, _ = socks(self.proxy, dest)
        try:
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: bench.test\r\nConnection: close\r\n\r\n".encode())
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            name = reply.getheader("X-Exit")
            assert name in ("A", "B") and (expected is None or name == expected), (name, expected)
            if path == "/hold":
                return sock, reply, reply.read(65536)
            data = reply.read()
            reply.close()
            if path == "/bulk":
                assert hashlib.sha256(data).hexdigest() == BULK_HASH
            else:
                assert data == name.encode()
            return name
        finally:
            if path != "/hold":
                sock.close()

    def start(self, expected):
        self.start_after = len(self.probes)
        before = clock()
        if self.native:
            self.runner.start()
            self.child = self.runner.process
        else:
            self.logstart = self.diagnostics.seek(0, 2)
            self.child = subprocess.Popen([self.binary, "run", "-c", str(self.runner.file)],
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=self.diagnostics)
            while True:
                if self.child.poll() is not None:
                    raise RuntimeError(self.tail())
                try:
                    with socket.create_connection(self.proxy, timeout=0.002):
                        break
                except OSError:
                    if elapsed(before) > 10000:
                        raise RuntimeError("startup timeout")
        # The first accepted socket is not always routed by initialized rules.
        # Record each mismatch (a failed correctness check) independently from
        # the time until the first correct decision. Never reuse a connection.
        while True:
            observed = self.request()
            if observed == expected:
                break
            self.early.append(dict(process=self.child.pid, index=self.revision+1,
                                   ms=elapsed(before), expected=expected, actual=observed))
            if self.native or elapsed(before) > 2000:
                raise AssertionError(self.early[-1])
        return elapsed(before)

    def tail(self):
        end = self.diagnostics.seek(0, 2)
        self.diagnostics.seek(self.logstart)
        data=self.diagnostics.read(min(end-self.logstart, 65536)).decode(errors="replace")
        probes=[s for s in data.splitlines() if "urltest" in s or ":18089" in s or "FATAL" in s]
        return "\n".join(probes[:12]) if probes else "no URLTest traces"

    def wait_checks(self, restart=False):
        # Some URLTest versions start their ticker on first use.
        self.request(dest=TOUCH)
        deadline = clock()+(0.8 if restart else 8)
        while len(self.probes) < self.start_after+50:
            if restart and clock() > deadline and self.child.poll() is None:
                # An observable legacy regression: some launches cancel the
                # whole URLTest wave. Keep measuring delivery and report it.
                return len(self.probes)-self.start_after
            if clock() > deadline or self.child.poll() is not None:
                raise AssertionError(("checks", len(self.probes), self.start_after, self.tail()))
            time.sleep(0.01)
        return len(self.probes)-self.start_after

    def stop(self):
        if not self.child:
            return
        if self.child.poll() is None:
            stats = sample(self.child)
            self.stopped.append(stats)
            self.cpu_base += stats["cpu"]
            if self.native:
                self.runner.stop()
            else:
                self.child.terminate()
                self.child.wait(timeout=6)
        for stream in [self.child.stderr, self.child.stdout]:
            if stream:
                stream.close()
        self.child = None

    def point(self, tag, detail=True):
        p = sample(self.child)
        if os.name == "posix" and pathlib.Path("/proc/meminfo").exists():
            for file, key in (("/proc/meminfo", "MemAvailable"),
                              (f"/proc/{self.child.pid}/smaps_rollup", "Pss")):
                try:
                    with open(file) as counters:
                        for line in counters:
                            if line.startswith(key + ":"):
                                p[key] = int(line.split()[1]) * 1024
                                break
                except (FileNotFoundError, PermissionError):
                    pass
        p.update(tag=tag, tMs=elapsed(self.origin), cpuAll=self.cpu_base+p["cpu"], pid=self.child.pid,
                 checks=len(self.probes))
        if self.native:
            r = self.runner.call("status", args=("-metrics",))
            for key in ("generation", "tcp", "udp", "oldFlows", "active"):
                p[key] = r[key]
            p["go"] = r["metrics"]
        elif detail:
            try:
                p["go"] = legacy_metrics(self.debug)
            except Exception as error:
                p["goError"] = str(error)[:128]
        self.samples.append(p)
        return p

    def change(self, active, expected=None):
        expected = expected or active
        cfg = self.config(active)
        before = clock()
        self.runner.write(cfg)
        if self.native:
            r = self.runner.call("apply", cfg)
            ack = elapsed(before)
            assert r["result"] == "applied", r
            assert r["generation"] == self.revision+1
            assert r["active"] == cfg["revision"]
            self.request(expected)
            timing = {"applyMs": r["durationUs"]/1000, "ackMs": ack, "old": r["oldFlows"],
                      "generation": r["generation"], "active": r["active"]}
        else:
            self.stop()
            start_ms = self.start(expected)
            timing = {"startMs": start_ms}
        timing.update(decisionMs=elapsed(before), exit=expected, pid=self.child.pid)
        if not self.native:
            timing["probesAtRestart"] = self.wait_checks(restart=True)
        self.revision += 1
        self.audit.append(timing)
        return timing

    def boot(self):
        fixture = self.write_list(100, True)
        self.runner.write(self.config("A"))
        startup = self.start("A")
        self.revision = 1
        self.wait_checks()
        self.request("A", dest=("x000009.bench.test", 18088))
        time.sleep(self.args.idle)
        self.point("idle")
        return {"startMs": startup, "small": fixture}

    def udp(self, sock, expected, index):
        packet = b"\0\0\0" + endpoint(TARGET)
        data = struct.pack("!I", index) + bytes(512)
        sock.send(packet + data)
        reply = sock.recv(2048)
        assert reply == packet + expected.encode() + data, "wrong UDP exit or corrupted reply"

    def fixed(self, tag, expected):
        totals, errors = {}, {}
        for kind in ("http", "dns", "udp"):
            times = []
            failures = []
            with contextlib.ExitStack() as stack:
                if kind == "udp":
                    udp = associate(stack, self.proxy)
                    udp.settimeout(1)
                def once(i):
                    if kind == "http":
                        self.request(expected)
                    elif kind == "dns":
                        assert dns.lookup(self.stub, "r%d.dns.bench.test" % i) == "192.0.2.7"
                    else:
                        self.udp(udp, expected, i)
                for n in range(8):
                    once(n)
                t0 = clock()
                cpu = sample(self.child)["cpu"]
                for n in range(self.args.samples):
                    pause = t0 + self.args.duration * n / self.args.samples - clock()
                    if pause > 0:
                        time.sleep(pause)
                    start = clock()
                    try:
                        once(n+8)
                        times.append(elapsed(start))
                    except (OSError, AssertionError, EOFError, http.client.HTTPException) as e:
                        failures.append([n, type(e).__name__])
                time.sleep(max(0, self.args.duration - (clock()-t0)))
                cost = sample(self.child)["cpu"]-cpu
                duration = clock()-t0
            totals[kind] = dict(ms=percentiles(times), rawMs=times, errors=failures, seconds=duration,
                                cpuSeconds=cost, rate=len(times)/duration)
            errors[kind] = len(failures)
        transfer = []
        cpu = sample(self.child)["cpu"]
        for _ in range(self.args.bulk):
            t0 = clock()
            self.request(expected, "/bulk")
            transfer.append(elapsed(t0))
        totals["bulk"] = dict(rawMs=transfer, cpuSeconds=sample(self.child)["cpu"]-cpu,
                              bytesEach=len(BULK), sha256=BULK_HASH,
                              mibSec=percentiles([len(BULK)*1000/1048576/t for t in transfer]))
        self.point(tag)
        totals["deliveryResult"] = "FAIL" if any(errors.values()) else "PASS"
        return totals

    def churn(self):
        # Ten fresh TCP requests per second while settings change. Probe and
        # download clients are independent of apply or restart acknowledgments.
        stop = threading.Event()
        attempts, held = [], []
        def traffic():
            while not stop.is_set():
                start = clock()
                try:
                    result = self.request()
                except (OSError, AssertionError, EOFError, http.client.HTTPException) as e:
                    result = type(e).__name__
                attempts.append([elapsed(origin), elapsed(start), result])
                stop.wait(max(0, 0.1-(clock()-start)))
        jobs = []
        def finish(hold, i):
            sock, response, initial = hold
            ok = False
            received = len(initial)
            digest = hashlib.sha256(initial)
            try:
                while chunk := response.read(65536):
                    received += len(chunk)
                    digest.update(chunk)
                ok = received == len(BULK) and digest.hexdigest() == BULK_HASH
            except (OSError, http.client.HTTPException):
                pass
            finally:
                response.close()
                sock.close()
                held.append(dict(when=i, ok=ok, bytes=received, sha256=digest.hexdigest()))
        first = len(self.audit)
        initial = self.point("preChanges")
        origin = clock()
        load = threading.Thread(target=traffic, daemon=True)
        load.start()
        active = "A"
        try:
            for i in range(self.args.changes):
                if i % max(1, self.args.changes//4) == 0 and len(jobs)<4:
                    download = self.request(active, "/hold")
                    job = threading.Thread(target=finish, args=(download,i), daemon=True)
                    jobs.append(job)
                    job.start()
                active = "B" if active == "A" else "A"
                self.change(active)
                if (i+1) % 10 == 0:
                    self.point("change%d" % (i+1), detail=False)
                # End with a burst of consecutive saves without pacing.
                if i < self.args.changes*0.8:
                    time.sleep(max(0, origin+self.args.period*(i+1)-clock()))
            last = self.point("held")
        finally:
            stop.set()
            self.ready.set()
            load.join(10)
            for job in jobs:
                job.join(15)
        time.sleep(self.args.idle)
        idle = self.point("drained")
        success = [t for _,t,k in attempts if k in ("A","B")]
        raw = self.audit[first:]
        assert len(held) == len(jobs)
        if self.native:
            assert last["oldFlows"] >= len(held), (last, held)
            assert last["go"]["oldGenerations"] >= len(held)
            assert len({r["pid"] for r in raw}) == 1 and all(h["ok"] for h in held)
            assert idle["oldFlows"] == idle["go"]["oldGenerations"] == idle["go"]["heldOutbounds"] == 0
            assert idle["go"]["probeTimers"] == 1 and idle["checks"] == 50
            assert len(success)==len(attempts), "unexpected interruption"
        return dict(changes=len(raw), decisionsMs=percentiles([r["decisionMs"] for r in raw]),
                    ackMs=percentiles([r["ackMs"] for r in raw if "ackMs" in r]),
                    applyingMs=percentiles([r["applyMs"] for r in raw if "applyMs" in r]),
                    checks=last["checks"]-initial["checks"], transfers=sorted(held,key=lambda h:h["when"]),
                    savedTransfers=sum(h["ok"] for h in held), backgroundMs=percentiles(success),
                    backgroundErrors=len(attempts)-len(success), background=attempts,
                    cpuSeconds=last["cpuAll"]-initial["cpuAll"], wallMs=last["tMs"]-initial["tMs"])

    def run(self):
        report = self.boot()
        report["before"] = self.fixed("before", "A")
        # Same pathname, three distinct, byte-identical fixtures for all engines.
        report["large"] = self.write_list(self.args.large, False)
        report["replaceLarge"] = self.change("A", "B")
        self.request("A", dest=("x000009.bench.test", 18088))
        time.sleep(self.args.idle)
        self.point("large")
        report["large2"] = self.write_list(self.args.large, True)
        report["replaceLarge2"] = self.change("A")
        time.sleep(self.args.idle)
        self.point("large2")
        report["small2"] = self.write_list(101, True)
        report["replaceSmall"] = self.change("A")
        time.sleep(self.args.idle)
        self.point("small")
        report["updates"] = self.churn()
        report["after"] = self.fixed("after", "A")
        time.sleep(self.args.idle)
        self.point("idleEnd")
        report.update(samples=self.samples, audit=self.audit,
                      incompleteChecks=[i+1 for i,r in enumerate(self.audit) if r.get("probesAtRestart", 50)<50],
                      probeTimesMs=[round((t-self.origin)*1000,3) for t in self.probes],
                      peak=max(max(s["peak"], s.get("rss", s.get("workingSet",0))) for s in self.samples+self.stopped))
        if self.native:
            assert self.samples[-1]["generation"] == self.args.changes+4
        return report


def run_one(args, name, fn, repeat):
    path = pathlib.Path(fn).resolve(strict=True)
    perf_start = time.perf_counter()
    start = clock()
    info = dict(profile=name, trial=repeat, size=path.stat().st_size, platform=platform.platform(),
                startedUtc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                harness=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(), cpuCount=os.cpu_count(),
                python=platform.python_version(), options={k:v for k,v in vars(args).items()
                                                        if k not in ("binary", "output")})
    with contextlib.ExitStack() as stack:
        if os.name != "nt":
            # Avoid DrvFS cold page faults on Linux during startup and control calls.
            copy = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))/"benchmark"
            shutil.copy2(path, copy)
            copy.chmod(0o700)
            path = copy
        info["version"] = subprocess.check_output([str(path), "version"], timeout=10).decode(errors="replace")
        lab = Lab(stack, path, name, args)
        try:
            info.update(lab.run())
            info["result"] = ("PASS" if all(info[tag]["deliveryResult"]=="PASS" for tag in ("before","after")) else "FAIL")
            info["continuity"] = ("PASS" if info["updates"]["savedTransfers"] == 4 and info["updates"]["backgroundErrors"] == 0 else "FAIL")
            info["restartChecks"] = ("NOT_RUN" if lab.native else
                                     "FAIL" if info["incompleteChecks"] else "PASS")
        except Exception:
            info.update(result="FAIL", error=traceback.format_exc(), samples=lab.samples, audit=lab.audit)
        info.update(early=lab.early, firstRoute="FAIL" if lab.early else "PASS" if lab.audit else "NOT_RUN")
        if lab.early:
            info["result"] = "FAIL"
        info["elapsedMs"] = elapsed(start)
        if clock is host_clock:
            info.update(hostClock=HOST_CLOCK, perfElapsedMs=(time.perf_counter()-perf_start)*1000,
                        benchstats=hashlib.sha256(pathlib.Path(__file__).with_name("benchstats.py").read_bytes()).hexdigest())
        filename = args.output/f"{name}-{repeat}.json"
        filename.write_text(json.dumps(info, indent=2), encoding="utf8")
        print(info["result"], filename, info.get("error", ""), flush=True)
        return info["result"]=="PASS" and (not lab.native or info["continuity"]=="PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", action="append", required=True, help="native-full=/path or legacy-name=/path")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--start", type=int, default=1)
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--changes", type=int, default=100)
    parser.add_argument("--large", type=int, default=100000)
    parser.add_argument("--duration", type=float, default=2.0)
    parser.add_argument("--period", type=float, default=0.2)
    parser.add_argument("--idle", type=float, default=1.0)
    parser.add_argument("--bulk", type=int, default=3)
    parser.add_argument("--host-clock", action="store_true",
                        help="Measure external boundaries on raw Linux time or Windows QPC. Go durations stay native.")
    opts = parser.parse_args()
    if opts.host_clock:
        clock = host_clock
    assert opts.changes > 0 and opts.changes % 2 == 0
    opts.output.mkdir(parents=True, exist_ok=True)
    entries = [s.split("=",1) for s in opts.binary]
    assert all(name.replace("-","").isalnum() for name,_ in entries)
    result = True
    for trial in range(opts.start, opts.start + opts.repeat):
        for name, exe in entries:
            result &= run_one(opts, name, exe, trial)
        entries = entries[1:] + entries[:1]
    raise SystemExit(0 if result else 1)
