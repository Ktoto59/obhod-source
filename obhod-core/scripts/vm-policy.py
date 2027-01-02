#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the signed routing-table boundary and actual LAN paths in a disposable VM."""
import argparse
import contextlib
import importlib
import json
from pathlib import Path
import re
import shutil
import socket
import threading

import accept
import vmguard

vmtest = importlib.import_module("openwrt-vm")
UPPER = (1 << 31) - 1
ADDRESSES = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
SELECTED = [vmguard.TARGET[0] + "/32"]

# No free-form commands via serial. One call advances one fixed step.
FIXTURE = r"""#!/bin/sh
set -eu
grep -q ' obhod_lab=disposable' /proc/cmdline
cd /root/lab
umask 077
n=0
if [ -f stage ]; then n=$(cat stage); fi
exec 2>&1
trap 'rc=$?; if [ "$rc" != 0 ]; then echo ABORT "$n" "$rc"; tail -20 /tmp/policy/*.log 2>/dev/null || true; fi; exit 0' EXIT

snapshot() {
    echo --rules4
    ip -4 rule show
    echo --rules6
    ip -6 rule show
    echo --main4
    ip -4 route show table main
    echo --main6
    ip -6 route show table main
    echo --tables
    nft list tables
    echo --netlink
    ./read-policy
}

empty() {
    test ! -e /sys/class/net/obhod-test
    test ! -e /tmp/policy/network-obhod-test.json
    snapshot
}

native() {
    snapshot
    echo --index
    cat /sys/class/net/obhod-test/ifindex
    echo --filter
    nft list table inet obhod_native
    echo --queues
    nft list ruleset > /tmp/policy/rules
    grep -w queue /tmp/policy/rules || :
}

legacy() {
    snapshot
    echo --filter
    nft list chain inet sing-box prerouting_prematch
}

stopped() {
    for attempt in $(seq 1 20); do
        if ! kill -0 "$1" 2>/dev/null; then empty; return; fi
        sleep 1
    done
    exit 1
}

case "$n" in
  0)
    mkdir /tmp/policy
    empty
    for table in 255 2147483648 2147483647; do
        echo --validate"$table"
        rc=0
        obhod-core validate -config "$table.json" || rc=$?
        echo "exit=$rc"
    done ;;
  1)
    obhod-core run -config 2147483647.json -state /tmp/policy/state -ipc /tmp/policy/socket \
        </dev/null >/tmp/policy/native.log 2>&1 &
    echo $! > native.pid
    for attempt in $(seq 1 20); do
        kill -0 "$(cat native.pid)"
        [ ! -s /tmp/policy/native.log ] || break
        sleep 1
    done
    echo --started
    cat /tmp/policy/native.log
    echo --status
    obhod-core status -ipc /tmp/policy/socket
    native ;;
  2|3) native ;;
  4)
    echo --stop
    obhod-core stop -ipc /tmp/policy/socket
    stopped "$(cat native.pid)" ;;
  5)
    ./sing-box obhod-capabilities | grep -x kernel-route-set-v1
    ./sing-box run -c legacy.json </dev/null >/tmp/policy/legacy.log 2>&1 &
    echo $! > legacy.pid
    for attempt in $(seq 1 20); do
        kill -0 "$(cat legacy.pid)"
        grep -q 'sing-box started' /tmp/policy/legacy.log && break
        sleep 1
    done
    grep -q 'sing-box started' /tmp/policy/legacy.log
    legacy ;;
  6|7) legacy ;;
  8)
    kill -TERM "$(cat legacy.pid)"
    stopped "$(cat legacy.pid)" ;;
  *) exit 1 ;;
esac
echo "$((n+1))" > stage
echo STEP "$n"
"""


def configs(address, other):
    def native(table):
        dns = dict(protocol="udp", server="127.0.0.1", port=5353)
        return dict(schema=1, revision="a", mode="tun", listen="127.0.0.1:22080", final="direct",
                    dns=dict(listen="127.0.0.1:1053", direct=[dns], proxy=[dns], ttl=30,
                             ipv6=True, fakePath="/tmp/policy/fake.db"),
                    tun=dict(name="obhod-test", stack="system", table=table, addresses=ADDRESSES,
                             routes=["0.0.0.0/0", "::/0"], interfaces=["br-lan"], selective=True),
                    nodes=[dict(id="A", type="socks5", server=address[0], port=address[1])],
                    rules=[dict(id="selected", cidrs=SELECTED, target="A")])

    legacy = dict(log=dict(level="info"),
                  inbounds=[dict(type="tun", tag="in", interface_name="obhod-test",
                                 address=ADDRESSES, stack="system", auto_route=True, auto_redirect=True,
                                 include_interface=["br-lan", "lo"], route_address_set=["selected"])],
                  outbounds=[dict(type="direct", tag="direct"),
                             dict(type="socks", tag="proxy", version="5",
                                  server=other[0], server_port=other[1])],
                  route=dict(auto_detect_interface=True, final="direct",
                             rules=[dict(rule_set=["selected"], action="route", outbound="proxy")],
                             rule_set=[dict(type="inline", tag="selected", rules=[dict(ip_cidr=SELECTED)])]))
    return {**{f"{t}.json": native(t) for t in (255, UPPER, UPPER+1)}, "legacy.json": legacy}


def prepare(stack, vm, events):
    # The UDP associate response must contain the test WAN address, not localhost.
    stack.callback(setattr, accept, "LO", accept.LO)
    accept.LO = vm.bind
    addresses = [accept.serve(stack, accept.Exit, name, events, threading.Event(), vm.bind)
                 for name in ("N", "L")]
    fixtures = configs(*addresses)
    for name, data in fixtures.items():
        (vm.dir/name).write_text(json.dumps(data, sort_keys=True) + "\n")
    (vm.dir/"ca.pem").touch()
    shutil.copyfile(vm.args.reader, vm.dir/"read-policy")
    (vm.dir/"read-policy").chmod(0o755)
    vmtest.write(vm.dir/"snapshot", FIXTURE)
    hashes = {f: vmtest.sha(vm.dir/f) for f in [*fixtures, "snapshot", "guest", "sing-box", "read-policy"]}
    with (vm.dir/"verify").open("a") as file:
        for name, sha in hashes.items():
            file.write(f"{sha}  /root/lab/{name}\n")
    return dict(binary=vm.binary, packages=vm.digests, hashes=hashes, fixtures=fixtures)


def read_step(vm, step):
    data = vm.raw("snapshot")
    (vm.args.logs/f"stage-{step}.txt").write_text(data)
    assert data.endswith(f"STEP {step}\n"), data[-1500:]
    pieces = re.split(r"^--(\w+)\n", data.rsplit("STEP ", 1)[0], flags=re.M)
    return dict(zip(pieces[1::2], pieces[2::2]))


def check_limits(row):
    result = {}
    for table in (255, UPPER, UPPER+1):
        raw, code = row[f"validate{table}"].splitlines()
        reply = json.loads(raw)
        if table == UPPER:
            assert code == "exit=0" and reply["result"] == "valid", reply
        else:
            err = reply["error"]
            assert code == "exit=2" and err["code"] == "invalid_config", reply
            assert err["path"] == "$.tun.table", reply
        result[table] = reply
    return result


def check_routes(row):
    network = json.loads(row["netlink"])
    assert len(network["rules"]) == 2 and len(network["routes"]) == 4, network
    index = int(row["index"])
    for family, af in ((4, socket.AF_INET), (6, socket.AF_INET6)):
        rules = row[f"rules{family}"]
        assert re.search(r"^9150:\s+.*fwmark 0x4f4249.*lookup 2147483647\b", rules, re.M), rules
        assert dict(family=af, table=UPPER, prefix=0, owner=253, type=1, priority=9150,
                    mark=0x4f4249) in network["rules"], network
        routes = [r for r in network["routes"] if r["family"] == af]
        assert len(routes) == 2 and all(r["table"] == UPPER and r["prefix"] == 0
                                       and r["owner"] == 253 for r in routes), routes
        assert any(r["type"] == 6 and r["priority"] == 42761 for r in routes), routes
        assert any(r["type"] == 1 and r["priority"] == 10 and r["device"] == index > 0
                   for r in routes), routes
    assert "jump classify" in row["filter"] and "br-lan" in row["filter"]
    assert not row["queues"].strip(), row["queues"]


def check_clean(initial, current):
    for key in ("main4", "main6", "rules4", "rules6", "tables", "netlink"):
        assert sorted(initial[key].splitlines()) == sorted(current[key].splitlines()), (key, initial, current)


def packets(snapshot, name):
    rows = snapshot["filter"].splitlines()
    if name == "L":
        net = json.loads(snapshot["netlink"])
        assert all(255 < r["table"] <= UPPER for r in net["rules"] + net["routes"]), net
        for af in (socket.AF_INET, socket.AF_INET6):
            redirect, = [r["table"] for r in net["rules"] if r["family"] == af and r["priority"] == 1]
            assert redirect != 2022 and any(r["family"] == af and r["table"] == redirect
                                            and r["type"] == 2 for r in net["routes"]), net
        lines = [line for line in rows if re.search(r"\bqueue\b", line)]
        assert len(lines) == 4 and any("br-lan" in line for line in rows), rows
        assert [re.search(r"\b(tcp|udp|icmp|icmpv6)\b", line)[0] for line in lines] == [
            "tcp", "udp", "icmp", "icmpv6"]
    else:
        check_routes(snapshot)
        lines = [line for line in rows if re.match(r"\s*meta mark set 0x0*4f4249 counter", line)]
    assert lines, rows
    return [int(re.search(r"counter packets (\d+)", line)[1]) for line in lines]


def meter():
    # Positive controls and leak counters on the other side of the guest's WAN.
    rules = []
    for label, (ip, port) in (("control", vmguard.UNSELECTED), ("selected", vmguard.TARGET)):
        for proto in ("tcp", "udp"):
            rules.append(f'iifname "tap1" ip daddr {ip} {proto} dport {port} '
                         f'counter drop comment "{label}_{proto}"')
    vmguard.nft("-f", "-", program="""
table inet lab_wan {
  chain observe {
    type filter hook prerouting priority -310; policy accept;
""" + "\n".join(rules) + "\n  }\n}\n")


def counters():
    rows = json.loads(vmguard.nft("-j", "list", "table", "inet", "lab_wan"))["nftables"]
    return {r["comment"]: next(e["counter"]["packets"] for e in r["expr"] if "counter" in e)
            for line in rows if (r := line.get("rule"))}


def exchange(vm, name, events, step):
    start = read_step(vm, step)
    if name == "N":
        started, status = json.loads(start["started"]), json.loads(start["status"])
        assert started["result"] == "running" and started["pid"] == status["pid"] > 0
        assert status["active"] == "a"
    else:
        for family in ("4", "6"):
            assert "dev lo " not in start["main"+family]
            ids = [int(i) for i in re.findall(r"lookup (-?\d+)", start["rules"+family])]
            assert ids and all(0 < t <= UPPER for t in ids), ids
    p0 = packets(start, name)
    before, offset = counters(), len(events)
    with socket.socket() as sock:
        sock.settimeout(.35)
        assert sock.connect_ex(vmguard.UNSELECTED) != 0
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.sendto(b"control", vmguard.UNSELECTED)

    def observed():
        result = counters()
        return all(result[k] > before[k] for k in ("control_tcp", "control_udp")) and result

    control = vmtest.lab.until(observed, 4)
    direct = read_step(vm, step+1)
    p1 = packets(direct, name)
    if name == "L":
        def bypass(row):
            return int(re.search(r"ip daddr != @inet4_route_address_set counter packets (\d+)", row["filter"])[1])
        assert bypass(direct) >= bypass(start)+2
    assert len(events) == offset and p0 == p1, (events, p0, p1)
    vmtest.tun.request(name, timeout=15)
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        vmtest.tun.send(udp, name)
    p2 = packets(read_step(vm, step+2), name)
    assert all(a < b for a, b in zip(p1[:2], p2[:2], strict=True)) and p1[2:] == p2[2:], (p0, p1, p2)
    assert events[offset:] == [(name, proto, vmguard.TARGET) for proto in ("TCP", "UDP")], events
    after = counters()
    assert after["selected_tcp"] == after["selected_udp"] == 0, after
    clean = read_step(vm, step+3)
    if name == "N":
        assert json.loads(clean["stop"])["pid"] == started["pid"]
    return clean, dict(events=events[offset:], packets=[sum(p) for p in (p0, p1, p2)],
                       wan=[before, control, after])


def exercise(vm):
    events = []
    report = prepare(vm.stack, vm, events)
    meter()
    vm.stack.callback(vmguard.nft, "delete", "table", "inet", "lab_wan")
    vm.start()
    dns = vm.raw("dns")

    def disabled():
        state = vm.call("status")
        assert not state["running"] and not state["enabled"]
        assert vm.raw("dns") == dns

    disabled()
    baseline = read_step(vm, 0)
    report["limits"] = check_limits(baseline)
    for name, key, step in (("N", "native", 1), ("L", "legacy", 5)):
        print(key, flush=True)
        clean, report[key] = exchange(vm, name, events, step)
        check_clean(baseline, clean)
        disabled()
    vm.finish()
    report.update(boots=vm.boots, kernelSHA=vmtest.sha(vm.kernel), clocks=vm.clocks,
                  version=vm.version, profile=vm.args.profile, arch=vm.arch,
                  ram=vm.args.ram, restored=True, result="PASS",
                  stages=[(vm.args.logs/f"stage-{i}.txt").read_text() for i in range(9)])
    (vm.args.logs/"report.json").write_text(json.dumps(report, indent=2)+"\n")
    print("PASS", vm.arch, vm.version, vm.args.profile, report["native"]["packets"],
          report["legacy"]["packets"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=vmtest.VM_TARGETS, required=True)
    parser.add_argument("--profile", choices=["full", "router"], required=True)
    parser.add_argument("--version", choices=vmtest.KERNELS, required=True)
    for key in ("kit", "logs", "agent", "tools", "legacy", "reader"):
        parser.add_argument("--"+key, type=Path, required=True)
    args = parser.parse_args()
    vmtest.lab.isolate()
    args.logs.mkdir()
    args.binary = args.kit/"matrix"/args.profile/("linux-"+args.arch)/"obhod-core"
    args.packages = args.kit/"packages/openwrt"
    args.ram = 128 if args.arch == "mipsle" else 192
    with contextlib.ExitStack() as stack:
        exercise(vmtest.VM(stack, args))


if __name__ == "__main__":
    main()
