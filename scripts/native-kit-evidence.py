#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect designated synthetic test evidence from an audit directory.

Use exact source paths. A stale or missing run must never be replaced by
another report found via a loose glob. Keep live device data out of the kit.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil


def boot_markers(folder, arch, version):
    """Only fixed diagnostic markers from the two disposable guest boots."""
    result = []
    for n in (1, 2):
        name = f"vm-{arch}-{version}-{n}.log"
        raw = (folder / name).read_bytes()
        lines = []
        for item in raw.splitlines():
            if item.startswith((b"VM-CLOCK ", b"VM-STATUS-WAIT ", b'{"arch":')) or item in (
                    b"VM-BOOT", b"VM-READY", b"Command failed: Request timed out"):
                lines.append(item.decode("utf-8"))
        result.append(dict(boot=name, sha256=hashlib.sha256(raw).hexdigest(), lines=lines))
    return result


def client_tests(path):
    text = path.read_text(encoding="utf-8-sig")
    entries = re.findall(r"^ *(✔|﹣) (.*?) \([\d.]+ms\)( # SKIP)?$", text, re.M)
    result = {name: bool(skip) for _, name, skip in entries}
    counts = {k: int(n) for k, n in re.findall(r"^ℹ (\w+) (\d+)$", text, re.M)}
    if not (len(result) == len(entries) == counts["tests"] and sum(result.values()) == counts["skipped"]
            and counts["pass"] + counts["skipped"] == counts["tests"] and
            counts["fail"] == counts["cancelled"] == counts["todo"] == 0 and
            all((icon == "﹣") == bool(skip) for icon, _, skip in entries)):
        raise ValueError(f"Incomplete client test report {path}")
    return result


def client_runs(base, exp6):
    """Keep each attempt, including failure to start the local test fixture."""
    startup = {
        "FakeIP keeps TCP/UDP on the selected tunnel without SNI and preserves names across core restarts",
        "router keeps a delayed domain on its proxy and leaves unrelated traffic direct",
    }
    if exp6:
        startup.add("urltest switches to a healthy proxy and fails closed when both proxies stop")
    prefix = "npm-c16-" if exp6 else "npm-c14-"
    env = (base / (prefix + "1") / "npm-env.log").read_bytes()

    def checked(folder, code):
        receipt = (base.resolve().parent / "tools/npm-c14-1.exit" if not exp6 and folder.name == "npm-c14-1"
                   else folder / "exit")
        if ((folder / "npm-env.log").read_bytes() != env or
                receipt.read_text(encoding="utf-8-sig").split()[0] != str(code)):
            raise ValueError(f"inconsistent test environment or exit {folder.name}")
        return folder / "npm.log"

    def failed(num, expected, messages):
        # The errors include local network metadata. Export only test
        # identities and digests. Never copy stack traces or the environment.
        raw = checked(base / (prefix + str(num)), 1).read_bytes()
        text = raw.decode("utf-8-sig").replace("\r\n", "\n")
        head, _, tail = text.partition("✖ failing tests:")
        cases = re.findall(r"^ *(✔|﹣|✖) (.*?) \([\d.]+ms\)( # SKIP)?$", head, re.M)
        counts = dict(re.findall(r"^ℹ (\w+) (\d+)$", head, re.M))
        if (len(cases) != 140 or len({n for _, n, _ in cases}) != 140 or
                {n for icon, n, _ in cases if icon == "✖"} != expected or
                [counts[k] for k in ("tests", "pass", "fail", "skipped", "cancelled", "todo")] !=
                ["140", str(138 - len(expected)), str(len(expected)), "2", "0", "0"] or
                any((icon == "﹣") != bool(skip) for icon, _, skip in cases) or
                not all(s in tail for s in messages)):
            raise ValueError(f"unexpected test results in run {num}")
        cases = {n: bool(skip) for _, n, skip in cases}
        return cases, {"result": "FAIL", "failed": sorted(expected), "log": hashlib.sha256(raw).hexdigest()}

    tests, parallel = failed(1, startup, ["Core failed to start", "Core starts with the generated router routing rules"])

    def completed(folder):
        path = checked(folder, 0)
        if client_tests(path) != tests:
            raise ValueError(f"inconsistent client tests {folder.name}")
        return {"result": "PASS", "log": digest(path)}

    runs = {"parallel": parallel}
    if exp6:
        original, bind = failed(2, {"DoH survives switching TCP-only HTTP tunnels and fails closed when both are down"},
                                ["start inbound/direct[dns-test]: listen udp 127.0.0.1:", "forbidden by its access permissions"])
        if original != tests:
            raise ValueError("different test cases on startup failure")
        runs["original"] = [bind] + [completed(base / (prefix + str(n))) for n in (3, 4, 5)]
    isolated = (6, 7, 8) if exp6 else (2, 3, 4)
    runs["isolated"] = [completed(base / (prefix + str(n))) for n in isolated]
    runs["current"] = completed(base / ("npm-c16-9" if exp6 else "npm-c15-1"))
    return tests, runs


def recovery_history(base, output, put):
    """Keep the failed run, the fixed repeat IDs and two controlled guest variants."""
    guest = base.resolve() / "guests-c16"
    first = guest / "mipsle-25-router-128-1"
    script = first / "lab.log"
    failure = "control returned during a competing apply"
    lines = script.read_text(encoding="utf-8-sig").splitlines()
    if lines.count("RuntimeError: guest: " + failure) != 1 or list(first.glob("vm-luci-*.json")):
        raise ValueError("expected the interrupted MIPSLE guest")
    log = (base.resolve().parent / "tools/guest-mipsle-c16-1.progress").read_text(encoding="utf-8-sig")
    times = re.findall(r"^(\S+Z) (START|FAIL) mipsle-25-router-128-1( VM exit 1)?$", log, re.M)
    if [(phase, suffix) for _, phase, suffix in times] != [("START", ""), ("FAIL", " VM exit 1")]:
        raise ValueError("expected the original MIPSLE failure window")
    for item in ("clocks.json", "wan.json", "traffic-mipsle-25.12.6-restart.json", "traffic-mipsle-25.12.6-reload.json"):
        put(first / "vm" / item, "recovery-order/" + item)
    runs = []
    for n in range(1, 4):
        root = guest / f"mipsle-25-router-128-{n}"
        hashes = re.findall(r"^Hash\s+: ([0-9A-F]{64})$", (root / "hashes.txt").read_text(encoding="utf-8-sig"), re.M)
        if len(hashes) != 6 or hashes[0].lower() != digest(root / "guest-mipsle") or (
                hashes[2].lower() != digest(root / "openwrt/SHA256SUMS")):
            raise ValueError("MIPSLE guest provenance")
        runs.append([h.lower() for h in hashes])
    data = dict(result="FAIL", message=failure, started=times[0][0], ended=times[1][0], inputs=runs,
                logSHA=digest(script), bootSHA=digest(first / "vm/vm-mipsle-25.12.6-1.log"))
    with (output / "recovery-order/first.json").open("x", encoding="utf-8", newline="\n") as out:
        print(json.dumps(data, indent=2), file=out)
    put(guest / "mipsle-25-router-128-3/vm-luci-mipsle-25.12.6.json", "recovery-order/repeat.json")
    for n in (1, 2):
        root = base.resolve() / f"h59-queue-{n}/out"
        if digest(root / "guest-mipsle") != digest(base.resolve() / f"h59-fixture-{n}/guest-mipsle"):
            raise ValueError("diagnostic agent mismatch")
        put(f"h59-fixture-{n}/SHA256SUMS", f"recovery-order/fixture-{n}.sha256")
        # Drop local checkout paths and timestamps from the diagnostic diff.
        patch = base.resolve() / f"h59-fixture-{n}/agent.patch"
        raw = patch.read_bytes()
        if digest(patch) + "  agent.patch" not in patch.with_name("SHA256SUMS").read_text().splitlines():
            raise ValueError("unexpected diagnostic patch")
        with (output / f"recovery-order/fixture-{n}.patch").open("xb") as out:
            out.write(b"--- a/scripts/vmtest/guest.go\n+++ b/scripts/vmtest/guest.go\n" + raw.split(b"\n", 2)[2])
        put(root / "vm-luci-mipsle-25.12.6.json", f"recovery-order/join-{n}.json")


def copy_evidence(base, output, include_long=False, *, exp6=False):
    core = "b6" if exp6 else "b5"
    client = "c16" if exp6 else "c15"
    stage = "client16-final" if exp6 else "client15-final"

    def put(source, dest):
        dst = output / dest
        if dst.exists():
            raise FileExistsError(dst)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base / source, dst)

    put(f"writer-exit-{core}-1/trial.json", "behavior/windows/handoff.json")
    put("busy-final-1/trials.jsonl", "behavior/windows/staging-retry.jsonl")
    # The core suite stays frozen. Recompute the client row from the final
    # run instead of reusing the inventory of the initial client archive.
    inventory = json.loads((base / "tests/inventory.json").read_bytes())
    before = client_tests(base.resolve().parent / "A-dbbb385/tests/npm.log")
    after, inventory["clientRuns"] = client_runs(base, exp6)
    retained = sorted(before.keys() & after.keys())
    inventory["suites"]["client"] = {
        "original": len(before), "candidate": len(after), "retained": retained,
        "changed": [test for test in retained if after[test] != before[test]],
        "removed": sorted(before.keys() - after.keys()), "added": sorted(after.keys() - before.keys()),
        "skipped": sorted(test for test in after if after[test]),
    }
    with (output / "inventory.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(inventory, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    put(f"tests/kit-portable-{client}-1.json", "portable.json")
    put("tests/windows-vm.json", "windows-vm.json")
    put(f"rebuild-core-{core}-1/matrix/manifest.txt", "rebuild/matrix.txt")
    put(f"rebuild-core-{core}-1/compare.log", "rebuild/compare.log")
    put(f"rebuild-win-{client}-2/result.json", "rebuild/rebuild.json")
    put(f"rebuild-win-{client}-2/packages/windows/SHA256SUMS", "rebuild/windows.sha256")
    put(f"rebuild-openwrt-{client}-1/openwrt/SHA256SUMS", "rebuild/openwrt.sha256")
    put(stage + "/package-audit-1.json", "package-audit.json")
    put(f"kit-ui-{client}-full-1/windows-ui.json", "ui/full.json")
    put(f"kit-ui-{client}-proxy-1/windows-proxy-ui.json", "ui/proxy.json")
    for version in ("24.10.4", "25.12.6"):
        put(f"luci-ui-{client}-1/{version}/evidence.json", f"ui/luci-{version}.json")
    for kind in ("source", "asar"):
        # Retain the complete JSON emitted by the UI test. Native error
        # stacks in the same log refer to machine-specific absolute paths.
        folder = base / f"ui-standard-{client}-1"
        prefix = b"UI_TEST_RESULT "
        records = (folder / (kind + ".log")).read_bytes().splitlines()
        result, = (line[len(prefix):] for line in records if line.startswith(prefix))
        put(f"ui-standard-{client}-1/{kind}.exit", f"ui/{kind}.exit")
        with (output / "ui" / (kind + ".json")).open("xb") as stream:
            stream.write(result + b"\n")
    for name in ("exit", "log", "sources", "check.previous", "archive"):
        put(f"standard-archive-{client}-1/" + name, "openwrt-system/" + name)
    for name in ("drivers", "archive-checked.log", "exit", "log", "sources"):
        put(f"restart-suite-{client}-1/" + name, "restart/" + name)
    for name in ("exit", "log", "sources"):
        for manager in ("apk", "opkg"):
            put(f"residual-{client}-{manager}-1/" + name, f"residual/{manager}/" + name)
    for manager in ("apk", "opkg"):
        for name in ("inputs", "log"):
            put(f"dns-filter-{client}-{manager}-1/" + name, f"dns-filter/{manager}/" + name)
    for name in ("exits", "control.log", "control-race.log"):
        put("pipe-1/" + name, "pipe/" + name)
    for file in (base / f"correctness-{core}-1").iterdir():
        if file.suffix in {".log", ".exit"} or file.name in {"results.json", "host.txt", "corpus.txt", "corpus.tar.gz"}:
            put(file.relative_to(base), "parsers/" + file.name)
    replay = "corpus-replay-2" if exp6 else "corpus-replay-1"
    for name in ("summary.json", "test.jsonl"):
        put(replay + "/" + name, "parsers/replay/" + name)
    for env, target in (("x64", "linux-amd64"), ("win", "windows-amd64"),
                        ("arm64", "linux-arm64"), ("mipsle", "linux-mipsle")):
        for file in (base / f"compat-{env}-2").glob("*.json"):
            put(file.relative_to(base), f"compat/{target}/" + file.name)
        if env in ("arm64", "mipsle"):
            for profile in ("full", "router", "standard", "minimal"):
                for suite in ("dns", "udp"):
                    name = f"{profile}-{suite}.json"
                    attempt = 2 if exp6 and env == "mipsle" else 1
                    put(f"dns-{env}-{attempt}/{name}", f"compat/{target}/{name}")
    if exp6:
        for name in ("incident.json", "ports.patch"):
            put("h61-before-2/" + name, "dns-port/" + name)
        put("h61-after-3/result.json", "dns-port/result.json")
        put("dns-mipsle-1/standard-udp.err", "udp-timing/1/standard-udp.err")
        for attempt in range(1, 5):
            for name in ("host", "exits", "starts"):
                put(f"dns-mipsle-{attempt}/{name}", f"udp-timing/{attempt}/{name}")
            if attempt in (3, 4):
                put(f"dns-mipsle-{attempt}/standard-udp.json", f"udp-timing/{attempt}/standard-udp.json")
    for system, run in (("linux", "behavior-1"), ("windows", "win-behavior-1")):
        dest = f"behavior/{system}"
        sessions = "sessions-lin-3" if system == "linux" else "sessions-win-3"
        revision = "revision-linux-1" if system == "linux" else "revision-win-1"
        for profile in ("full", "router", "standard", "minimal"):
            put(f"{revision}/{profile}.jsonl", f"{dest}/revision-{profile}.jsonl")
        for name in ("commit.json", "staging.json"):
            put(f"{run}/{name}", f"{dest}/{name}")
        for profile, suffix in (("full", ""), ("router", "-router")):
            put(f"{sessions}/{profile}.json", f"sessions/{system}-{profile}.json")
            put(f"{run}/cutover{suffix}.json", f"{dest}/cutover-{profile}.json")
            put(f"{run}/migration-{profile}.log", f"{dest}/migration-{profile}.json")
            waves = "probes-linux" if system == "linux" else "probes-win-" + profile
            put(f"{waves}/{profile}.json", f"{dest}/waves-{profile}.json")
            if system == "linux":
                put(f"{run}/pressure{suffix}.log", f"{dest}/pressure-{profile}.json")

    for arch in ("amd64", "arm64", "mipsle"):
        put(f"reapply-wire-{arch}-1/cycles.json", f"sessions/wire-{arch}.json")
    for profile in ("full", "router"):
        put(f"stop-win-1/{profile}.jsonl", f"stops/windows-{profile}.jsonl")
    if include_long:
        # Reproduction records predate the candidate. These paths deliberately
        # point to the original tests, never a substitute for a candidate run.
        history = base.resolve().parent / "B-77aca1d" if exp6 else base.resolve()
        if not exp6:
            put("h42-tick-arm64-5/out/vm/wan.json", "wan-arm64-24.json")
        else:
            recovery_history(base, output, put)
            for file in ("test.go", "pure.log", "race.log"):
                put("h60-op-1/" + file, "wan-recovery/operation/" + file)
            for n in range(1, 7):
                put(f"h49-diag-arm64-24-b6-2/out/vm/diagnostic-{n}.json",
                    f"wan-recovery/repeat/24.10.4-{n}.json")
            put("matched-c16-1/arm64-25-full-192-1/vm/migration.json", "matched/migration.json")
            put("matched-c16-1/arm64-25-full-192-1/vm-luci-arm64-25.12.6.json", "matched/traffic.json")
        # The interrupted attempt on exp.5 is not attributed to exp.6.
        for run in ((1,) if exp6 else (1, 2, 3, 4)):
            src = f"h41-pending-{'16' if exp6 else '15'}-{run}/out"
            put(f"{src}/vm/questions.jsonl", f"mipsle-dns/pending-{run}.jsonl")
            if run == 2:
                put("h50-timeout-1/incident.json", "mipsle-dns/pending-2-failure.json")
                put(f"{src}/vm/clocks.json", "mipsle-dns/pending-2-clocks.json")
            else:
                put(f"{src}/vm-luci-mipsle-24.10.4.json", f"mipsle-dns/pending-{run}.json")
        for manifest in ("packages.json", "SHA256SUMS"):
            put(history / "client14-final/packages/openwrt" / manifest, "wan-recovery/previous/" + manifest)
        for version in ("24.10.4", "25.12.6"):
            for n in range(1, 7):
                put(history / f"h49-diag-arm64-{version[:2]}-1/out/vm/diagnostic-{n}.json",
                    f"wan-recovery/previous/{version}-{n}.json")
                run = "b6-1" if exp6 else "2"
                put(f"h49-diag-arm64-{version[:2]}-{run}/out/vm/diagnostic-{n}.json",
                    f"wan-recovery/{version}-{n}.json")
        put(base.resolve().parents[1] / "native-switch/packages/openwrt/packages.json", "upgrade/reference.json")
        for mode in ("base", "busy"):
            run = 2 if exp6 and mode == "busy" else 1
            put(f"stop-isolated-{client}/arm64-25-full-{client}-{mode}-{run}/vm-luci-arm64-25.12.6.json",
                f"stops/{mode}.json")
        for arch in ("amd64", "arm64", "mipsle"):
            ram = 128 if arch == "mipsle" else 192
            for v in ("24.10.4", "25.12.6"):
                for profile in ("full", "router"):
                    # Pinned run IDs, never search for a passing report.
                    attempt = 2 if exp6 and (arch, v, profile) == ("mipsle", "25.12.6", "router") else 1
                    name = f"{arch}-{v[:2]}-{profile}-{ram}-{attempt}"
                    saved = f"{arch}-{v}-{profile}-{ram}.json"
                    put(f"guests-{client}/{name}/vm-luci-{arch}-{v}.json", f"guests/{saved}")
                    put(f"policy-{client}-1/{arch}-{v}-{profile}/report.json", f"policy/{saved}")
                    for job in (["guests", "upgrade"] if arch == "amd64" else ["guests"]):
                        markers = boot_markers(base / f"{job}-{client}" / name / "vm", arch, v)
                        dest = output / "startup" / job / saved
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with dest.open("x", encoding="utf-8", newline="\n") as out:
                            print(json.dumps(markers, indent=2), file=out)
                    if arch == "amd64":
                        put(f"upgrade-{client}/{name}/vm/migration.json", f"upgrade/{saved}")
                        put(f"upgrade-{client}/{name}/vm-luci-{arch}-{v}.json", f"upgrade/traffic/{saved}")
        guard, tick, reload_run = ("b6-1", "b6-1", "b6-1") if exp6 else ("7", "7", "5")
        for root, name, label in ((history, "h42-guard-1", "before"), (history, "h43-guard-1", "service-before"),
                                  (base, "h43-guard-" + guard, "candidate")):
            for entry in ("inputs", "status", "opkg.log", "apk.log"):
                put(root.resolve() / name / entry, f"stop-order/{label}/{entry}")
        for arch in ("amd64", "arm64"):
            put(history / f"h42-tick-{arch}-1/out/vm/h42.json", f"stop-order/before/{arch}.json")
            root = f"h42-tick-{arch}-{tick}/out"
            put(root + "/vm/h42.json", f"stop-order/candidate/{arch}.json")
            put(f"{root}/vm-luci-{arch}-24.10.4.json", f"stop-order/candidate/{arch}-traffic.json")
        for root, run, label in ((history, "1", "service-before"), (base, reload_run, "candidate")):
            folder = root.resolve() / f"h43-check-amd64-{run}/out"
            for test in ("h43", "migration"):
                name = "reload" if test == "h43" else test
                put(folder / f"vm/{test}.json", f"stop-order/{label}/{name}.json")
        put(f"h43-check-amd64-{reload_run}/out/vm-luci-amd64-25.12.6.json", "stop-order/candidate/reload-traffic.json")
        put(history / "client11-final/packages/openwrt/packages.json", "stop-order/service-before/reference.json")
        if not exp6:
            put("h41-incident-1/incident.json", "mipsle-dns/incident.json")
            put("h41-questions-2/out/vm/questions.jsonl", "mipsle-dns/questions.jsonl")
            # Keep both independent reboots from .10 separate from the .11 matrix.
            put("client10-final/packages/openwrt/packages.json", "mipsle-dns/reference.json")
            put("guests-c10/mipsle-24-router-128-2/vm-luci-mipsle-24.10.4.json", "mipsle-dns/repeat-2.json")
            repeat = base / "guests-c10/mipsle-24-router-128-3"
            put(repeat / "vm-luci-mipsle-24.10.4.json", "mipsle-dns/repeat-3.json")
            markers = boot_markers(repeat / "vm", "mipsle", "24.10.4")
            with (output / "mipsle-dns/startup-3.json").open("x", encoding="utf-8", newline="\n") as out:
                print(json.dumps(markers, indent=2), file=out)
        for system, short in (("windows", "win"), ("linux", "lin")):
            for profile in ("full", "router"):
                put(f"{short}-ret-{profile}/retention.json", f"retention/{system}-{profile}.json")
                put(f"{short}-ret-A-{profile}/retention.json", f"reference-retention/{system}-{profile}.json")
                platform = "win" if system == "windows" else system
                for name, suffix in (("BA", ""), ("AB", "-2")):
                    for trial in range(7):
                        for label in ("A", "B"):
                            record = f"native-{label}-{trial}.json"
                            put(f"pairs-{platform}{suffix}/{profile}/{record}",
                                f"pairs/{system}-amd64/{profile}/{name}/{record}")
                            if system == "linux":
                                put(f"pairs-linux-raw{suffix}/{profile}/{record}",
                                    f"pairs/linux-amd64-raw/{profile}/{name}/{record}")
        if not exp6:
            for source, label in (("A-1", "reference"), ("2", "before-c7-1"), ("3", "before-c7-2")):
                put(f"legacy-quota-{source}/vm/pressure-legacy.json", f"fallback-pressure/{label}.json")
            put("client6-final/packages/openwrt/packages.json", "fallback-pressure/before-c7-packages.json")
            put("client12-final/packages/openwrt/packages.json", "fallback-pressure/c12-packages.json")
            for run in (13, 14, 15):
                directory = base.resolve().parent / f"h24-lan-h31-net-{run}/legacy-quota-3"
                put(directory / "vm/pressure-legacy.json", f"fallback-pressure/c12-timeout-{run}.json")
            # The two actual recovery tests use the packaged clients under a
            # sustained quota and continue verifying DNS from the synthetic LAN.
            for run, label in ((18, "candidate-1"), (19, "candidate-2")):
                directory = base.resolve().parent / f"h24-lan-h31-net-{run}/legacy-quota-3"
                put(directory / "vm/pressure-legacy.json", f"fallback-pressure/{label}.json")
                put(directory / "vm-budget-arm64-25.12.6.json", f"fallback-pressure/{label}-traffic.json")
            # Keep superseded client receipts for the actual refusal and wrong
            # resolver. The last guest ran both backends against the same lists.
        for folder, label in ((history / "h37-b-1", "refused"), (history / "h37-txt-b-1", "mixed"),
                              (base.resolve() / f"h39-combined-{client}-2", "candidate")):
            put(folder / "out/vm/pressure-legacy.json", f"active-dns/{label}.json")
            put(folder / "out/vm-budget-arm64-25.12.6.json", f"active-dns/{label}-ui.json")
        put(f"h39-combined-{client}-2/out/vm/native-h39.json", "active-dns/native.json")
        put(history / "client8-final/packages/openwrt/packages.json", "active-dns/refused-packages.json")
        put(history / "client9-final/packages/openwrt/packages.json", "active-dns/mixed-packages.json")
        put(history / "held-live-a-full-1/log.jsonl", "long-streams/a.jsonl")
        put("held-live-b-full-1/log.jsonl", "long-streams/b.jsonl")
        soak = "home-soak-b6-1" if exp6 else "home-soak-b5-3"
        for name in ("report.json", "result.json", "events.jsonl"):
            put(f"{soak}/{name}", "soak/" + name)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verifier_template(exp6=False):
    """Render only the fixed build selector. The verifier needs no sidecar modules."""
    path = Path(__file__).with_name("native-verify-kit.py")
    body = path.read_text(encoding="utf-8")
    selector = '\nBUILD = "0.2.0-exp.5"\n'
    if body.count(selector) != 1 or body.count("@INDEX@") != 2:
        raise ValueError("unexpected verifier template")
    if exp6:
        body = body.replace(selector, '\nBUILD = "0.2.0-exp.6"\n')
    return body


def copy_guides(folder, exp6=False):
    here = Path(__file__).resolve().parent
    guide = "native-kit-readme-exp6.md.in" if exp6 else "native-kit-readme.md.in"
    for src, name in ((here / guide, "README.md"),
                      (here.parent / "docs/native-core/0.2.0/ROLLBACK.md", "ROLLBACK.md")):
        text = src.read_text(encoding="utf-8")
        with (folder / name).open("x", encoding="utf-8", newline="\n") as out:
            out.write(text)


def seal(folder, *, exp6=False):
    index = folder / "SHA256SUMS"
    entry = folder / "verify.py"
    if entry.exists() or index.exists() or not (folder / "validation").is_dir():
        raise FileExistsError("Only seal an unsealed, populated staging directory")
    copy_guides(folder, exp6)
    paths = sorted(f for f in folder.rglob("*") if f.is_file())
    with index.open("x", encoding="utf-8", newline="\n") as out:
        for path in paths:
            print(digest(path), path.relative_to(folder).as_posix(), sep="  ", file=out)
    template = verifier_template(exp6)
    with entry.open("x", encoding="utf-8", newline="\n") as out:
        out.write(template.replace("@INDEX@", digest(index)))
    print(digest(entry), " verify.py")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path, help="revision evidence root")
    parser.add_argument("output", type=Path, help="fresh kit containing matrix/ and packages/")
    parser.add_argument("--exp6", action="store_true", help="seal the exp.6 revision instead of exp.5")
    args = parser.parse_args()
    if not all((args.output / name).is_dir() for name in ("matrix", "packages")):
        parser.error("missing products in staging area")
    copy_evidence(args.base, args.output / "validation", include_long=True, exp6=args.exp6)
    seal(args.output, exp6=args.exp6)
