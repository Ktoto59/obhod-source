#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare guest resources on the installed OpenWrt Native, an earlier build and legacy lite.

The VM and both synthetic TCP receivers run on isolated TAPs. No real router,
user profile, system proxy or host route is used. The guest reads its own
/proc instead of attributing the emulator's working set to the software.
"""
import argparse
import contextlib
import importlib
import json
from pathlib import Path
import shutil
import sys
import threading
import time
from urllib.parse import urlsplit

import benchmark

# Keep imports for evidence verification portable on Windows. VM-only imports
# are deliberately confined to main, after argument parsing.
ORDER = ["native", "stable", "stable", "native"] * 2
STAGES = [("idle", 100, True), ("large", 10000, False),
          ("replace", 10000, True), ("small", 101, True)]


class Fixtures(benchmark.Lab):
    """Use the same profile generator and JSON list writer, no host children."""

    def __init__(self, folder):
        self.folder = folder
        self.listfile = folder/"sites.json"
        self.nodes = ["A", "B"] + ["N%02d" % i for i in range(2, 50)]
        self.identity = None
        self.proxy = (benchmark.LO, 18701)
        self.stub = (benchmark.LO, 18702)
        self.upstream, self.debug = 18703, 18704
        self.exit = {"A": 18711, "B": 18712}

    def write(self, directory, receiver):
        specs = []
        for name in ("native", "stable"):
            self.native = name == "native"
            series = []
            for i, (stage, count, include) in enumerate(STAGES):
                self.revision = i
                spec = self.write_list(count, include)
                self.listfile.rename(directory/f"{name}-{i}.list")
                doc = self.config("A")
                items = doc["nodes" if self.native else "outbounds"]
                for node in items:
                    if node.get("type") in ("socks5", "socks"):
                        node["server"] = receiver
                if self.native:
                    doc.pop("limits")  # use normal OpenWrt default
                    obj = doc["lists"][0]
                else:
                    doc["log"]["level"] = "error"
                    obj = doc["route"]["rule_set"][0]
                obj["path"] = "/root/lab/sites.json"
                (directory/f"{name}-{i}.json").write_text(json.dumps(doc, separators=(",", ":")))
                series.append(dict(stage=stage, **spec))
            if specs and specs != series:
                raise ValueError("List bytes differ between engines")
            specs = series
        return specs


def check_trial(data):
    engine = data["engine"]
    rows = data["points"]
    if engine not in ("native", "baseline", "stable") or [row["Stage"] for row in rows] != [s[0] for s in STAGES]:
        raise ValueError("Unexpected guest trial")
    for row in rows:
        if not (len(row["Exits"]) == 9 and set(row["Exits"]).issubset({"A", "B"})
                and 0 < row["RSSKiB"] <= row["HighWaterKiB"] < row["TotalKiB"]
                and 0 < row["AvailableKiB"] < row["TotalKiB"]
                and min(row["DecisionUs"], row["FDs"], row["PID"], row["StartTicks"]) > 0):
            raise ValueError("Inconsistent guest counters")
    identities = {(r["PID"], r["StartTicks"]) for r in rows}
    if len(identities) != (4 if engine == "stable" else 1):
        raise ValueError("Unexpected child replacement")
    if "ProcessExit" in rows[0]:
        expected_exit = [0] * 4 if engine == "stable" else [None, None, None, 0]
        if [r["ProcessExit"] for r in rows] != expected_exit:
            raise ValueError("Unexpected exit of measured child")
        if engine != "stable" and not all(0 < r["AcknowledgedUs"] <= r["DecisionUs"] for r in rows):
            raise ValueError("Invalid acknowledgment timing")
    probes = len(data["probesMs"])
    visits = sum(len(row["Exits"]) + len(row["Early"] or []) + 1 for row in rows)
    if (set(data["accepts"]) != {"A", "B"} or data["probesMs"] != sorted(data["probesMs"])
            or min(data["probesMs"], default=0) < 0
            or probes+visits != sum(data["accepts"].values()) or min(data["accepts"].values()) <= 0):
        raise ValueError("Missing receiver observations")
    expected = 200 if engine == "stable" else 50
    checks = probes == expected
    if "received" in data:
        received = data["received"]
        paths = [("decision", 18088), ("touch", 18090)] + [("domain", 18088)] * 8
        arrivals = [item["ms"] for item in received]
        if ([(item["kind"], item["port"]) for item in received] != paths * len(rows)
                or arrivals != sorted(arrivals) or not 0 <= arrivals[0] <= arrivals[-1] <= data["elapsedSec"] * 1000 + .01
                or any(item["exit"] not in ("A", "B") for item in received)):
            raise ValueError("Inconsistent HTTP receiver log")
        actual = "".join(item["exit"] for item in received if item["kind"] != "touch")
        if actual != "".join(row["Exits"] for row in rows):
            raise ValueError("Exits differ on the guest and the HTTP receivers")
        # The synthetic group has 49 node IDs on A and one on B. Check
        # receiver totals as well as the aggregate number of probes.
        for side, count in (("A", 49), ("B", 1)):
            observed = data["accepts"][side] - sum(item["exit"] == side for item in received)
            if observed < 0:
                raise ValueError("Fewer accepts than receiver records")
            checks = checks and observed == count * (expected // 50)
    ok = all(r["Exits"] == label+"A"*8 and not r["Early"] for r, label in zip(rows, "ABAA"))
    return dict(result="PASS" if ok else "FAIL", checks="PASS" if checks else "FAIL")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--arch", choices=["amd64", "arm64", "mipsle"], required=True)
    ap.add_argument("--guest", type=Path, required=True, help="vmbench guest executable")
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--profile", choices=["full", "router"], default="router")
    ap.add_argument("--baseline", type=Path, help="the exact earlier Native of the same build profile")
    ap.add_argument("--tools", type=Path)
    ap.add_argument("--pairs", type=int, choices=range(1, 13), default=6)
    ap.add_argument("--reverse", action="store_true")
    ap.add_argument("--sample", action="store_true", help="measure the guest every 250 ms")
    ap.add_argument("--control", choices=["both", "native", "stable"], default="both")
    args = ap.parse_args()
    vmtest = importlib.import_module("openwrt-vm")
    vmtest.lab.isolate()
    root = args.root.resolve()
    arch = args.arch
    version = "25.12.6"
    if not __debug__ or args.output.exists():
        raise RuntimeError("enable assertions and choose a new output")
    exe = root/"final"/args.profile/("linux-"+arch)/"obhod-core"
    legacy = root/"baseline"/f"sing-box-linux-{arch}-lite"
    opts = argparse.Namespace(binary=exe, legacy=legacy, profile=args.profile, arch=arch,
                              packages=root/"packages/openwrt", tools=args.tools or vmtest.lab.TOOLS,
                              agent=root/"validation"/("guest-"+arch), version=version,
                              ram=128 if arch == "mipsle" else 192,
                              logs=args.output.parent/"vm-bench-logs")
    with contextlib.ExitStack() as stack:
        vm = vmtest.VM(stack, opts)
        d = vm.dir
        shutil.copyfile(args.guest, d/"vmbench")
        (d/"vmbench").chmod(0o755)
        order = ORDER
        if args.baseline:
            shutil.copyfile(args.baseline, d/"obhod-core-A")
            (d/"obhod-core-A").chmod(0o755)
            if vmtest.sha(d/"obhod-core-A") == vm.binary:
                raise ValueError("Baseline is identical to the candidate")
            order = []
            for trial in range(args.pairs+1):
                pair = ["baseline", "native"]
                if bool(trial % 2) == args.reverse:
                    pair.reverse()
                if args.control == "stable":
                    pair = ["stable" if s == "baseline" else s for s in pair]
                elif args.control == "both":
                    pair.insert(0 if trial % 2 else 2, "stable")
                order.extend(pair)
        (d/"ca.pem").touch()  # no TLS in the local memory test
        directory = d/"fixtures"
        directory.mkdir()
        fixture = Fixtures(d)
        lists = fixture.write(directory, vm.bind)
        hashes = {p.relative_to(d).as_posix(): vmtest.sha(p)
                  for p in [d/"vmbench", d/"sing-box", *sorted(directory.iterdir())]}
        if args.baseline:
            hashes["obhod-core-A"] = vmtest.sha(d/"obhod-core-A")
        with (d/"verify").open("a") as verify:
            for filename, digest in hashes.items():
                verify.write(f"{digest}  /root/lab/{filename}\n")
        # Slow emulated starts may outlast one RPC. Poll the same invocation,
        # publishing its return code last. No command is accepted over RPC.
        dispatch = "\n".join(f"  {i}) test={name} ;;" for i, name in enumerate(order))
        vmtest.write(d/"snapshot", """#!/bin/sh
set -eu
export SAMPLE_GUEST=@SAMPLE@
cd /root/lab
n=0
if test -f invocation; then n=$(cat invocation); fi
case "$n" in
@DISPATCH@
  *) exit 1 ;;
esac
file="trial-$n"
if test ! -e "$file.started"; then
  touch "$file.started"
  (
    code=0
    ./vmbench "$test" > "$file.json" 2> "$file.log" || code=$?
    echo "$code" > "$file.tmp"
    mv "$file.tmp" "$file.done"
  ) </dev/null >/dev/null 2>&1 &
fi
for j in $(seq 1 20); do
  if test -e "$file.done"; then
    echo $((n+1)) > invocation
    cat "$file.done" "$file.log" "$file.json"
    exit
  fi
  sleep 1
done
echo pending
""".replace("@DISPATCH@", dispatch).replace("@SAMPLE@", str(int(args.sample))))
        servers = {}
        probes = []
        received = []

        def observe(label, port, line):
            method, resource, _ = line.decode("ascii").split()
            if method != "GET":
                raise ValueError("Unexpected HTTP request")
            received.append(dict(exit=label, port=port, kind=urlsplit(resource).path.removeprefix("/"),
                                 ms=round(1000 * (time.monotonic() - begin), 2)))

        class Receiver(benchmark.Receiver):
            def exchange(self, sock):
                super().exchange(sock)
                self.server.observed.append(time.monotonic())

        for label, port in fixture.exit.items():
            server = stack.enter_context(benchmark.Listener((vm.bind, port), Receiver))
            server.name, server.identity = label, None
            server.observed, server.probes = [], probes
            server.observe = observe
            servers[label] = server
            threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
            stack.callback(server.shutdown)
        vm.start()
        status = vm.call("status")
        assert not status["enabled"] and not status["running"]
        dns = vm.raw("dns")
        data = dict(arch=arch, version=version, ramMiB=opts.ram, packages=vm.digests,
                    profile=args.profile, sample=args.sample, order=order, reverse=args.reverse,
                    control=args.control, pairs=args.pairs if args.baseline else None,
                    binary=vm.binary, hashes=hashes, lists=lists, boots=vm.boots,
                    clock="guest monotonic us for decisions, host monotonic ms for arrivals", trials=[])
        for i, name in enumerate(order):
            probes.clear()
            received.clear()
            for server in servers.values():
                server.observed.clear()
            begin = time.monotonic()
            while True:
                response = vm.raw("snapshot").splitlines()
                if response != ["pending"]:
                    break
                if time.monotonic() - begin > 225:
                    raise TimeoutError("Guest did not publish trial outcome")
            if response[0] != "0":
                print("\n".join(response[1:])[:4000], file=sys.stderr)
                raise RuntimeError(f"Guest {name} trial {i+1} exited {response[0]}")
            for line in response[1:-1]:
                print(line, file=sys.stderr)
            points = json.loads(response[-1])
            trial = dict(engine=name, points=points, elapsedSec=time.monotonic()-begin,
                         received=received.copy(),
                         probesMs=[round((t-begin)*1e3, 2) for t in sorted(probes)],
                         accepts={k: len(s.observed) for k,s in servers.items()})
            data["trials"].append(trial)
            try:
                trial.update(check_trial(trial))
            finally:
                args.output.write_text(json.dumps(data, indent=2)+"\n", encoding="utf8")
            print(arch, i+1, name, trial["result"], trial["checks"], len(probes),
                  [r["RSSKiB"] for r in points], flush=True, file=sys.stderr)
        status = vm.call("status")
        assert not status["enabled"] and not status["running"] and vm.raw("dns") == dns
        vm.finish()
        data["clocks"] = vm.clocks
        data["restored"] = True
        data["byEngine"] = {
            engine: "PASS" if all(t["result"] == t["checks"] == "PASS"
                                  for t in data["trials"] if t["engine"] == engine) else "FAIL"
            for engine in sorted(set(order))
        }
        data["result"] = "PASS" if all(t["result"] == t["checks"] == "PASS" for t in data["trials"]) else "FAIL"
        args.output.write_text(json.dumps(data, indent=2)+"\n", encoding="utf8")
        if data["result"] != "PASS":
            raise SystemExit(1)


if __name__ == "__main__":
    main()
