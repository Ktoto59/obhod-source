# SPDX-License-Identifier: Apache-2.0
"""Measure only the two disconnected TAPs in openwrt-vm.py's private namespace."""
import concurrent.futures
import contextlib
import http.client
import json
import os
import socket
import subprocess
import threading
from time import monotonic as now

TARGET = ("198.51.100.77", 8443)
UNSELECTED = ("198.51.103.77", 8443)


def check_startup(row):
    stamps = row["startup"]
    if [p["stage"] for p in stamps] != ["setup", "ready"]:
        raise ValueError(("missing serial boot clock marker", row))
    start, end = stamps
    wall = end["hostUs"] - start["hostUs"]
    guest = round((end["guestSec"] - start["guestSec"]) * 1e6)
    if not 0 < .95 * wall <= guest <= 1.05 * wall:
        raise ValueError(("guest clock outside 5% during boot", row))


def check_clock(row, arch):
    """Bound both sides of the serial transaction in the accelerator's clock domain.

    KVM follows the hardware clock. TCG follows the QEMU process clock.
    Record both and select by the launch mode, never by the observed drift.
    """
    accel = row["accelerator"]
    if accel != "tcg" and not (accel == "kvm" and arch == "amd64"):
        raise ValueError(("unexpected accelerator", arch, accel))
    a, b = row["begin"], row["end"]
    for start, stop in (("beforeUs", "afterUs"), ("rawBeforeUs", "rawAfterUs")):
        if not 0 < a[start] <= a[stop] < b[start] <= b[stop]:
            raise ValueError(("invalid clock bracket", row))
    left, right = ("rawBeforeUs", "rawAfterUs") if accel == "kvm" else ("beforeUs", "afterUs")
    elapsed = b["guestUs"] - a["guestUs"]
    shortest = b[left] - a[right]
    longest = b[right] - a[left]
    if not (0 < a["guestUs"] < b["guestUs"] and 0 < a["utcUs"] < b["utcUs"]
            and .95 * longest <= elapsed <= 1.05 * shortest):
        raise ValueError(("guest clock or serial uncertainty outside 5%", row))


def nft(*args, program=None):
    if (os.getpid() != 1 or {n for i, n in socket.if_nameindex()} != {"lo", "tap0", "tap1"}
            or not os.environ.get("OBHOD_LAB_PARENT")):
        raise RuntimeError("private two-TAP guest fixture required")
    return subprocess.check_output(["nft", *args], input=program, text=True)


def counters():
    data = json.loads(nft("-j", "list", "table", "inet", "lab_wan"))
    result = {}
    for record in data["nftables"]:
        if rule := record.get("rule"):
            result[rule["comment"]] = next(t["counter"]["packets"] for t in rule["expr"] if "counter" in t)
    assert set(result) == {"protected", "control"}
    return result


@contextlib.contextmanager
def meter():
    nft("-f", "-", program=f"""
table inet lab_wan {{
  chain observe {{
    type filter hook prerouting priority -310; policy accept;
    iifname "tap1" ip daddr {TARGET[0]} tcp dport {TARGET[1]} counter drop comment "protected"
    iifname "tap1" ip daddr {UNSELECTED[0]} tcp dport {UNSELECTED[1]} counter drop comment "control"
  }}
}}
""")
    try:
        yield
    finally:
        nft("delete", "table", "inet", "lab_wan")


def control():
    before = counters()["control"]
    with socket.socket() as sock:
        sock.settimeout(.4)
        assert sock.connect_ex(UNSELECTED) != 0
    counts = counters()
    assert counts["control"] > before, "unselected TCP did not reach the WAN counter"
    return counts


def request(origin):
    start = now()
    outcome = {"ms": round((start-origin)*1000, 3)}
    try:
        with socket.create_connection(TARGET, timeout=4) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")
            with http.client.HTTPResponse(sock) as reply:
                reply.begin()
                name = reply.getheader("X-Exit")
                valid = name in ("A", "B") and reply.status == 200 and reply.read(32) == name.encode()
                outcome["exit"] = name if valid else "invalid"
    except (OSError, http.client.HTTPException) as exc:
        outcome["error"] = type(exc).__name__
    outcome["durationMs"] = round((now()-start)*1000, 3)
    return outcome


def outage(scenario, reject):
    # A controlled receiver closes just the selected synthetic exit. Leave
    # both the direct path and the other VLESS peer available.
    pre = control()
    mark = len(scenario.events)
    reject.set()
    try:
        failure = request(now())
    finally:
        reject.clear()
    refused = scenario.events[mark:]
    assert ("B", "VLESS", *TARGET) in refused and "error" in failure
    assert ("A", "VLESS", *TARGET) not in refused
    recovered = request(now())
    post = control()
    assert recovered.get("exit") == "B" and pre["protected"] == post["protected"] == 0
    return dict(refused=failure, restored=recovered, before=pre, after=post)


def wan(scenario, active, ifindex):
    """Probe once at WAN-up, without waiting for an idle or repaired status."""
    vm = scenario.sys
    identity = ("pid", "started", "active", "generation")
    receipt = dict(before={k: active[k] for k in identity}, ifindex=ifindex, samples=[])
    out = vm.args.logs / "wan.json"
    try:
        with meter(), concurrent.futures.ThreadPoolExecutor(max_workers=1) as worker:
            receipt["pre"] = control()
            assert vm.call("wan")["up"]
            begin = len(scenario.events)
            first = worker.submit(request, now())
            try:
                status = scenario.idle(receipt["samples"])
            finally:
                receipt["first"] = first.result()
                receipt["receivers"] = [e[0] for e in scenario.events[begin:] if e[1:] == ("VLESS", *TARGET)]
                receipt["post"] = control()
            receipt["afterIndex"] = int(vm.raw("ifindex"))
            assert receipt["pre"]["protected"] == receipt["post"]["protected"] == 0
            assert receipt["first"].get("exit") == "B" and receipt["receivers"] == ["B"], receipt
            assert status["running"] and not status.get("error"), receipt
            after = json.loads(status["nativeStatus"])
            assert all(after[k] == active[k] for k in identity), receipt
            assert not after.get("networkPending") and receipt["afterIndex"] == ifindex, receipt
            return receipt
    finally:
        # A later diagnostic can see an entirely different operation.
        out.write_text(json.dumps(receipt, indent=2) + "\n")


def watch(scenario, op):
    vm = scenario.sys
    out = vm.args.logs/f"traffic-{vm.arch}-{vm.version}-{op}.json"
    points, threads = [], []
    done = threading.Event()
    pre = control()
    assert request(now()).get("exit") == "B"
    base = len(scenario.events)
    origin = now()
    # KVM can finish a reload in less than 100 ms. Keep the 10 Hz budget
    # for the much slower TCG guests and explicitly count skipped slots.
    fast = vm.arch == "amd64"
    period = .01 if fast else .1
    capacity = 12 if fast else 4
    skipped = 0
    # The serial RPC blocks. This sampler keeps opening new connections on
    # the LAN while the guest restarts fw4 and while the hooks are missing.
    with concurrent.futures.ThreadPoolExecutor(max_workers=capacity) as jobs:
        def run():
            nonlocal skipped
            while not done.wait(period):
                if sum(not j.done() for j in threads) < capacity:
                    threads.append(jobs.submit(request, origin))
                else:
                    skipped += 1

        worker = threading.Thread(target=run)
        worker.start()
        try:
            begin = now()
            observed = vm.call("firewallOnly", op)
            end = now()
        finally:
            done.set()
            worker.join()
            points = [f.result() for f in threads]
            out.write_text(json.dumps(dict(operation=op, before=pre, points=points), indent=2)+"\n")
    arrivals = [e[0] for e in scenario.events[base:] if e[1:] == ("VLESS", *TARGET)]
    after = request(origin)
    post = control()
    wall = round((end-begin)*1000, 3)
    valid = (observed["firstRead"] and observed["runtimeHooks"] and bool(points)
             and all(p.get("exit") == "B" for p in points) and after.get("exit") == "B"
             and arrivals == ["B"] * len(points) and post["protected"] == 0)
    # The last in-flight probe can outlive the RPC. Keep both RPC timestamps
    # on the same monotonic clock as the samples, independent of worker.join().
    record = dict(operation=op, **observed, durationMs=wall, before=pre, after=post,
                  rpcBeginMs=round((begin-origin)*1000, 3), rpcEndMs=round((end-origin)*1000, 3),
                  requestedIntervalMs=int(period*1000), maxConcurrent=capacity, skipped=skipped,
                  samples=len(points), points=points, firstAfter=after, receivers=arrivals,
                  result="PASS" if valid else "FAIL")
    out.write_text(json.dumps(record, indent=2)+"\n")
    return record
