#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise strict DNS rules in a private router, with an isolated LAN client.

As root on Linux with iproute2, nftables and both OpenWrt rootfs archives:
unshare -mnpf --mount-proc --kill-child python3 -B scripts/test-openwrt-dns-guard.py
"""
from contextlib import ExitStack
import errno
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("audit", HERE.with_name("test-openwrt-audit.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def run(*args, data=None):
    return subprocess.run(args, input=data, capture_output=True, text=True, timeout=8, check=True).stdout


def network(stack):
    if not __debug__ or os.getpid() != 1 or os.geteuid() or socket.if_nameindex() != [(1, "lo")]:
        raise SystemExit("Requires a fresh unshare -mnpf --mount-proc --kill-child")
    lan = subprocess.Popen(["unshare", "-n", "sleep", "120"])
    stack.callback(lan.wait, 3)
    stack.callback(lan.terminate)
    ns = Path(f"/proc/{lan.pid}/ns/net")
    for _ in range(100):
        if ns.exists() and not ns.samefile("/proc/self/ns/net"):
            break
        time.sleep(.01)
    else:
        raise RuntimeError("Could not isolate LAN client")
    peer = ("nsenter", "-n", "-t", str(lan.pid))
    run("ip", "link", "add", "br-lan", "type", "veth", "peer", "name", "client")
    run("ip", "link", "set", "client", "netns", str(lan.pid))
    for dev in ("obhod-tun", "wan0"):
        run("ip", "link", "add", dev, "type", "dummy")
    for dev, ip4, ip6 in (("br-lan", "10.11.0.1/24", "fd00:11::1/64"),
                           ("obhod-tun", "172.19.0.1/30", "fdfe:dcba:9876::1/126"),
                           ("wan0", "10.12.0.1/24", "fd00:12::1/64"),
                           ("client", "10.11.0.2/24", "fd00:11::2/64")):
        enter = peer if dev == "client" else ()
        run(*enter, "ip", "link", "set", dev, "up")
        run(*enter, "ip", "address", "add", ip4, "dev", dev)
        run(*enter, "ip", "-6", "address", "add", ip6, "dev", dev, "nodad")
    run("ip", "route", "add", "172.19.0.6/32", "dev", "obhod-tun")
    run("ip", "-6", "route", "add", "fdfe:dcba:9876::6/128", "dev", "obhod-tun")
    run(*peer, "ip", "route", "add", "default", "via", "10.11.0.1")
    run(*peer, "ip", "-6", "route", "add", "default", "via", "fd00:11::1")
    for flag in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        Path("/proc/sys/net", flag).write_text("1\n")
    return peer


def guard(manager, config):
    fixture = audit.Audit()
    fixture.manager = manager
    try:
        fixture.setUp()
        fixture.write("var/run/obhod/config.json", json.dumps(config))
        r = fixture.run_in("ucode", "/usr/libexec/obhod/dns-guard.uc")
        assert r.returncode == 0, r.stderr
        return r.stdout
    finally:
        fixture.doCleanups()


TARGETS = {"172.19.0.2": "tun", "fdfe:dcba:9876::2": "tun",
           "172.19.0.6": "tun", "fdfe:dcba:9876::6": "tun",
           "10.12.0.2": "wan", "fd00:12::2": "wan"}


def send(host, port, proto):
    if host not in TARGETS or port not in (53, 5354):
        raise ValueError("Unexpected test endpoint")
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                       socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        if proto == "tcp":
            sock.connect_ex((host, port))
        else:
            try:
                sock.sendto(b"h37", (host, port))
            except OSError as e:
                # A local output drop/reject can fail sendto synchronously.
                # The counters and the unguarded control decide the result.
                if e.errno not in (errno.EPERM, errno.EACCES, errno.ECONNREFUSED):
                    raise


def packets():
    objects = json.loads(run("nft", "-j", "list", "counters", "table", "inet", "lab"))["nftables"]
    return {o["counter"]["name"]: o["counter"]["packets"] for o in objects if "counter" in o}


def observe(peer, host, port, proto):
    before = packets()
    if peer:
        run(*peer, sys.executable, "-B", str(HERE), "--send", host, str(port), proto)
    else:
        send(host, port, proto)
    time.sleep(.02)
    after = packets()
    return {k: after[k] - before[k] for k in before}


def main():
    with ExitStack() as stack:
        lan = network(stack)
        check(lan)


def check(lan):
    # Tally actual packets after the guard and stop them inside this namespace.
    run("nft", "-f", "-", data="""table inet lab {
    counter tun {}
    counter wan {}
    chain egress {
        type filter hook postrouting priority 1; policy accept;
        oifname "obhod-tun" meta l4proto { tcp, udp } th dport { 53, 5354 } counter name tun drop
        oifname "wan0" meta l4proto { tcp, udp } th dport { 53, 5354 } counter name wan drop
    }
}
""")
    config = dict(inbounds=[dict(type="tun", tag="tun-in", interface_name="obhod-tun",
                                 auto_route=True, auto_redirect=True, include_interface=["br-lan", "lo"],
                                 address=["172.19.0.1/30", "fdfe:dcba:9876::1/126"])],
                  route=dict(rules=[dict(inbound=["tun-in"], action="hijack-dns",
                                         network=["tcp", "udp"], port=53)]))
    failures = []
    for manager in ("apk", "opkg"):
        for stage in ("control", "sing-box", "native"):
            if stage != "control":
                profile = dict(config, backend="native") if stage == "native" else config
                rules = guard(manager, profile)
                run("nft", "-f", "-", data=rules)
            count = 0
            for peer in (lan, ()):
                for host, kind in TARGETS.items():
                    for proto in ("tcp", "udp"):
                        for port in (53, 5354):
                            want = {"tun": 0, "wan": 0}
                            peer_dns = host in ("172.19.0.2", "fdfe:dcba:9876::2")
                            if (stage == "control" or port == 5354 or
                                    (kind == "tun" and (stage == "native" or peer_dns))):
                                want[kind] = 1
                            measured = observe(peer, host, port, proto)
                            if measured != want:
                                failures.append([manager, stage, "forward" if peer else "output",
                                                 host, proto, port, want, measured])
                            count += 1
            if stage != "control":
                run("nft", "delete", "table", "inet", "obhod_dns_guard")
            print(manager, stage, count, "cumulative mismatches", len(failures), flush=True)
    if failures:
        raise AssertionError(failures)
    print("PASS IPv4/IPv6 output and forward, independent WAN controls")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--send"]:
        if socket.if_nametoindex("client") <= 1 or len(socket.if_nameindex()) != 2:
            raise SystemExit("Requires private LAN namespace")
        send(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    else:
        main()
