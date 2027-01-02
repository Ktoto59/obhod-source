#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the offline verifier on an independent, disposable copy."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def trial(kit, scratch, exp6=False):
    # Accept only our template. The executable, ASAR and guest packages in a kit
    # are never invoked during verification.
    evidence = runpy.run_path(str(Path(__file__).with_name("native-kit-evidence.py")))
    template = evidence["verifier_template"](exp6)
    entry = kit / "verify.py"
    index = (kit / "SHA256SUMS").read_bytes()
    original = entry.read_bytes()
    require(original == template.replace("@INDEX@", sha(index)).encode(), "unexpected verifier")
    folder = scratch / "copy"
    results = {}

    def verify(where, name, reason=None):
        outcome = subprocess.run([sys.executable, "-I", "-X", "utf8", str(where / "verify.py")],
                                 cwd=scratch, capture_output=True, encoding="utf-8", timeout=240)
        if reason is None:
            require(outcome.returncode == 0, outcome.stderr)
            require(json.loads(outcome.stdout)["offlineVerification"] == "PASS", outcome.stdout)
        else:
            require(outcome.returncode == 1 and outcome.stderr.startswith("FAIL ValueError") and
                    reason in outcome.stderr.replace("\\", "/"), (name, outcome.stderr[-240:]))
        results[name] = "PASS"

    verify(kit, "original")
    shutil.copytree(kit, folder, copy_function=shutil.copyfile)
    verify(folder, "copy")

    def swap(name, data, label, semantic=None):
        path = folder / name
        before = path.read_bytes()
        require(before != data, "ineffective mutation")
        path.write_bytes(data)
        verify(folder, label, name)
        if semantic:
            # Simulate an internally consistent but invalid packaging run.
            # Recompute only the copy's manifest and the matching template.
            old_line = f"{sha(before)}  {name}\n".encode()
            new_line = f"{sha(data)}  {name}\n".encode()
            require(index.count(old_line) == 1, name)
            replaced = index.replace(old_line, new_line)
            (folder / "SHA256SUMS").write_bytes(replaced)
            (folder / "verify.py").write_bytes(template.replace("@INDEX@", sha(replaced)).encode())
            verify(folder, label + "_reindexed", semantic)
            (folder / "SHA256SUMS").write_bytes(index)
            (folder / "verify.py").write_bytes(original)
        path.write_bytes(before)

    name = "matrix/full/linux-amd64/obhod-core"
    raw = bytearray((kit / name).read_bytes())
    raw[-1] ^= 1
    swap(name, raw, "modified_binary")
    name = "validation/inventory.json"
    inventory = json.loads((kit / name).read_bytes())
    inventory["clientRuns"]["parallel"]["result"] = "PASS"
    swap(name, json.dumps(inventory).encode(), "hidden_startup_failure", "parallel client launch history")
    inventory["clientRuns"]["parallel"]["result"] = "FAIL"
    last = inventory["clientRuns"]["isolated"].pop()
    swap(name, json.dumps(inventory).encode(), "missing_isolated_run", "isolated client tests")
    inventory["clientRuns"]["isolated"].append(last)
    current = inventory["clientRuns"].pop("current")
    swap(name, json.dumps(inventory).encode(), "missing_current_run", "candidate client tests")
    inventory["clientRuns"]["current"] = current
    suite = inventory["suites"]["linux-full"]
    suite["added"].pop()
    suite["candidate"] -= 1
    swap(name, json.dumps(inventory).encode(), "missing_test", "test names changed in linux-full")
    if exp6:
        name = "validation/inventory.json"
        required = json.loads((kit / name).read_bytes())
        suite = required["suites"]["linux-full"]
        suite["added"].remove("vision.TestVisionEstablishedTransition")
        suite["candidate"] -= 1
        swap(name, json.dumps(required).encode(), "missing_transition_test", "test names changed in linux-full")
        name = "validation/mipsle-dns/pending-1.jsonl"
        questions = [json.loads(line) for line in (kit / name).read_bytes().splitlines()]
        questions[9]["ordinal"] = 1
        swap(name, b"".join(json.dumps(q).encode() + b"\n" for q in questions),
             "not_first_after_pending", "pending DNS first reply")
        name = "validation/udp-timing/1/exits"
        swap(name, (kit / name).read_bytes().replace(b"standard-udp 1", b"standard-udp 0"),
             "hidden_udp_timeout", "UDP exit history")
        name = "validation/udp-timing/1/standard-udp.err"
        swap(name, b"", "removed_udp_diagnostic", "UDP missed deadline")
        name = "validation/udp-timing/4/standard-udp.json"
        swap(name, (kit / "validation/udp-timing/3/standard-udp.json").read_bytes(),
             "reused_udp_timing", "UDP distinct repetitions")
        name = "validation/matched/migration.json"
        update = json.loads((kit / name).read_bytes())
        update["cores"]["B"] = update["cores"]["A"]
        swap(name, json.dumps(update).encode(), "wrong_core_update", "core-only upgrade inputs")
        name = "validation/matched/traffic.json"
        traffic = json.loads((kit / name).read_bytes())
        traffic["verifiedUpdate"]["exit"] = "B"
        swap(name, json.dumps(traffic).encode(), "misdirected_core_update", "core-only route and settings")
        name = "validation/inventory.json"
        preflight = json.loads((kit / name).read_bytes())
        preflight["clientRuns"]["original"].pop(0)
        swap(name, json.dumps(preflight).encode(), "lost_bind_failure", "original DNS fixture outcomes")
        name = "validation/dns-port/incident.json"
        failure = json.loads((kit / name).read_bytes())
        failure["bind"]["udp"] = "bound"
        swap(name, json.dumps(failure).encode(), "false_dns_preflight", "DNS fixture bind failure")
        name = "validation/dns-port/result.json"
        swap(name, b"{}", "no_dns_bind_control", "DNS fixture binds")
        name = "validation/dns-port/ports.patch"
        swap(name, b"", "lost_dns_test_patch", "DNS fixture patch")
        name = "validation/wan-recovery/24.10.4-3.json"
        fresh = json.loads((kit / name).read_bytes())
        for item in fresh["trace"]:
            item.pop("fw4Lock", None)
        swap(name, json.dumps(fresh).encode(), "unobserved_wan_refresh", "WAN refreshed without pending error")
        name = "validation/wan-recovery/operation/race.log"
        swap(name, b"".join((kit / name).read_bytes().splitlines(True)[2:]),
             "partial_reconcile_coverage", "reconcile operation coverage")
        name = "validation/recovery-order/first.json"
        attempt = json.loads((kit / name).read_bytes())
        attempt["result"] = "PASS"
        swap(name, json.dumps(attempt).encode(), "hidden_recovery_failure", "interrupted recovery")
        name = "validation/recovery-order/repeat.json"
        swap(name, (kit / "validation/guests/mipsle-25.12.6-router-128.json").read_bytes(),
             "duplicate_recovery", "independent recovery repeats")
        name = "validation/recovery-order/fixture-2.patch"
        swap(name, b"", "lost_recovery_fixture", "queue diagnostic inputs")
        name = "validation/recovery-order/join-1.json"
        diag = json.loads((kit / name).read_bytes())
        diag["post"]["exit"] = "A"
        swap(name, json.dumps(diag).encode(), "wrong_recovery_route", "queue recovery identity")
        name = "validation/recovery-order/join-2.json"
        diag = json.loads((kit / name).read_bytes())
        diag["contention"]["extra"]["early"] = 0
        swap(name, json.dumps(diag).encode(), "missing_early_reply", "joined recovery receipt")
    else:
        name = "validation/wan-arm64-24.json"
        attempt = json.loads((kit / name).read_bytes())
        attempt["samples"][0]["networkPending"] = False
        swap(name, json.dumps(attempt).encode(), "hidden_wan_failure", "interrupted WAN run")
        name = "validation/mipsle-dns/pending-2.jsonl"
        questions = [json.loads(line) for line in (kit / name).read_bytes().splitlines()]
        questions[9]["ordinal"] = 1
        swap(name, b"".join(json.dumps(q).encode() + b"\n" for q in questions),
             "not_first_after_pending", "pending DNS first reply")
        name = "validation/mipsle-dns/pending-2-failure.json"
        timeout = json.loads((kit / name).read_bytes())
        timeout["result"] = "PASS"
        swap(name, json.dumps(timeout).encode(), "hidden_tcp_failure", "MIPSLE timeout inputs")
        name = "validation/mipsle-dns/pending-2-clocks.json"
        clocks = json.loads((kit / name).read_bytes())
        clocks[1]["end"] = clocks[0]["end"]
        swap(name, json.dumps(clocks).encode(), "fake_mipsle_end", "MIPSLE incomplete clock")
        name = "validation/mipsle-dns/pending-4.jsonl"
        altered = [json.loads(row) for row in (kit / name).read_bytes().splitlines()]
        altered[-1]["answer"] = "198.18.255.254"
        swap(name, b"".join(json.dumps(q).encode() + b"\n" for q in altered),
             "wrong_pending_trace", "pending DNS probe receipt")
    name = "validation/mipsle-dns/pending-1.json"
    pending_report = json.loads((kit / name).read_bytes())
    pending_report["probes"][10]["core"]["pending"] = pending_report["probes"][9]["core"]["pending"]
    swap(name, json.dumps(pending_report).encode(), "uncleared_pending", "pending DNS discard")
    name = "validation/wan-recovery/24.10.4-5.json"
    observation = json.loads((kit / name).read_bytes())
    observation["first"]["samples"][-1]["networkPending"] = False
    swap(name, json.dumps(observation).encode(), "hidden_lock", "WAN delayed release")
    name = "validation/wan-recovery/25.12.6-1.json"
    observation = json.loads((kit / name).read_bytes())
    observation["end"][-1]["networkPending"] = True
    swap(name, json.dumps(observation).encode(), "false_recovery", "WAN recovery status")
    name = "validation/wan-recovery/previous/25.12.6-2.json"
    observation = json.loads((kit / name).read_bytes())
    observation["firstCheck"] = "PASS"
    swap(name, json.dumps(observation).encode(), "lost_wan_incident", "WAN initial failure")
    name = "validation/parsers/corpus.txt"
    swap(name, (kit / name).read_bytes().split(b"\n", 1)[1], "missing_input", "corpus manifest")
    name = "validation/parsers/replay/summary.json"
    replay = json.loads((kit / name).read_bytes())
    replay["total"] -= 1
    swap(name, json.dumps(replay).encode(), "incomplete_replay", "replay provenance")
    name = "validation/parsers/reference-router.log"
    swap(name, (kit / name).read_bytes().replace(b"matches=19", b"matches=18", 1),
         "missing_packet", "packet coverage")
    name = "validation/ui/full.json"
    diagnostics = json.loads((kit / name).read_bytes())
    diagnostics["diagnostics"][0]["automatic"]["ip"] = 1
    swap(name, json.dumps(diagnostics).encode(), "unexpected_ip_request", "manual diagnostics")
    name = "validation/ui/proxy.json"
    diagnostics = json.loads((kit / name).read_bytes())
    diagnostics["diagnostics"][1]["manual"]["route"] = 1
    swap(name, json.dumps(diagnostics).encode(), "broken_manual_route", "manual diagnostics")
    name = "validation/ui/luci-24.10.4.json"
    luci = json.loads((kit / name).read_bytes())
    luci["checks"]["nativeDOM"] = False
    swap(name, json.dumps(luci).encode(), "missing_native_dom", "luci-24.10.4.json")
    luci["checks"]["nativeDOM"] = True
    del luci["checks"]["idleRPC"]
    swap(name, json.dumps(luci).encode(), "missing_idle_rpc", "luci-24.10.4.json")
    name = "validation/residual/apk/log"
    swap(name, (kit / "validation/residual/opkg/log").read_bytes(), "wrong_residual_os", "residual coverage")
    name = "validation/openwrt-system/log"
    lines = (kit / name).read_bytes().splitlines(keepends=True)
    swap(name, b"".join(lines[1:]), "missing_openwrt_system", "system test coverage")
    name = "validation/restart/archive-checked.log"
    raw = (kit / name).read_bytes()
    swap(name, raw.replace(b"/rpcd/obhod: OK", b"/rpcd/obhod: FAILED"),
         "unchecked_rpcd", "restart archive inputs")
    name = "validation/restart/drivers"
    lines = (kit / name).read_bytes().splitlines(keepends=True)
    swap(name, b"".join(lines[:-1]), "missing_driver", "restart driver inputs")
    name = "validation/restart/log"
    lines = (kit / name).read_bytes().splitlines(keepends=True)
    swap(name, b"".join(lines[1:]), "missing_restart_case", "restart coverage")
    name = "validation/behavior/linux/cutover-full.json"
    swap(name, (kit / name.replace("-full.", "-router.")).read_bytes(),
         "other_binary_report", "cutover-full.json")
    trial = json.loads((kit / name).read_bytes())
    first = next(row for row in trial["receipts"] if row[2][1] == 17002)
    first[0] = "A"
    swap(name, json.dumps(trial).encode(), "wrong_first_route", "receiver")
    name = "validation/behavior/linux/pressure-full.json"
    pressure = json.loads((kit / name).read_bytes())
    pressure["afterFailure"]["revision"] = "r4"
    swap(name, json.dumps(pressure).encode(), "lost_active_profile", "afterFailure")
    name = "validation/behavior/windows/waves-router.json"
    wave = json.loads((kit / name).read_bytes())
    wave["waves"][1]["afterPriorStatus"] = 315
    swap(name, json.dumps(wave).encode(), "schedule_shift", "wave")
    name = "validation/behavior/windows/handoff.json"
    handoff = json.loads((kit / name).read_bytes())
    handoff["cases"][0]["closed"]["files"] = 1
    swap(name, json.dumps(handoff).encode(), "orphan_file", "handoff.json")
    name = "validation/behavior/windows/migration-router.json"
    history = json.loads((kit / name).read_bytes())
    history["steps"][6]["pending"] = ""
    swap(name, json.dumps(history).encode(), "lost_pending_on_downgrade", "migration states")
    name = "validation/behavior/linux/migration-full.json"
    history = json.loads((kit / name).read_bytes())
    history["steps"][2]["received"][0] = "direct"
    swap(name, json.dumps(history).encode(), "wrong_upgrade_route", "migration traffic")
    name = "validation/behavior/windows/staging-retry.jsonl"
    trials = [json.loads(line) for line in (kit / name).read_bytes().splitlines()]
    trials[-1]["afterRetry"] = trials[-1]["beforeRetry"]
    swap(name, b"".join((json.dumps(t) + "\n").encode() for t in trials),
         "orphan_after_unlock", "staging-retry.jsonl")
    name = "validation/behavior/windows/revision-minimal.jsonl"
    trials = [json.loads(line) for line in (kit / name).read_bytes().splitlines()]
    trials[2]["firstExits"][0] = trials[2]["receivers"][1] = "B"
    swap(name, b"".join((json.dumps(t) + "\n").encode() for t in trials),
         "mixed_applied_before_restart", "revision-minimal.jsonl")
    name = "validation/behavior/linux/revision-standard.jsonl"
    trials = [json.loads(line) for line in (kit / name).read_bytes().splitlines()]
    trials[1]["undoReplay"][1][1] += 1
    swap(name, b"".join((json.dumps(t) + "\n").encode() for t in trials),
         "rewritten_rollback_receipt", "revision-standard.jsonl")
    name = "validation/compat/linux-amd64/router-udp.json"
    udp = json.loads((kit / name).read_bytes())
    udp["samples"][2]["at"] = 19.934
    swap(name, json.dumps(udp).encode(), "missed_udp_window", "UDP timing")
    name = "validation/compat/linux-mipsle/router-udp.json"
    udp = json.loads((kit / name).read_bytes())
    udp["events"][-1][0] = "B"
    swap(name, json.dumps(udp).encode(), "stun_broken", "UDP destinations")
    name = "validation/compat/linux-arm64/full-dns.json"
    dns = json.loads((kit / name).read_bytes())
    dns["observed"][-1][0] = "A"
    swap(name, json.dumps(dns).encode(), "old_fakeip_route", "FakeIP routes")
    dns = json.loads((kit / name).read_bytes())
    dns.pop("emulator")
    swap(name, json.dumps(dns).encode(), "missing_emulator", "DNS emulator")
    name = "validation/compat/linux-amd64/full-wan.json"
    wan = json.loads((kit / name).read_bytes())
    wan["wan"]["control"] -= 1
    swap(name, json.dumps(wan).encode(), "missing_wan_control", "full-wan.json")
    name = "validation/startup/guests/arm64-25.12.6-full-192.json"
    boot = json.loads((kit / name).read_bytes())
    boot[1]["lines"].insert(2, "VM-STATUS-WAIT 2")
    swap(name, json.dumps(boot).encode(), "wrong_readiness_sequence", "readiness sequence")
    boot = json.loads((kit / name).read_bytes())
    boot[0]["lines"][-3] = "{}"
    swap(name, json.dumps(boot).encode(), "missing_boot_identity", "startup binary")
    name = "validation/guests/arm64-24.10.4-full-192.json"
    guest = json.loads((kit / name).read_bytes())
    receipt = next(event for event in guest["events"] if event[2] == "vm2.lab.example.org")
    receipt[0] = "A"
    swap(name, json.dumps(guest).encode(), "misrouted_lan", "guest receiver receipts")
    guest = json.loads((kit / name).read_bytes())
    guest["events"].pop(next(i for i, event in enumerate(guest["events"]) if event[1] == "DoH"))
    swap(name, json.dumps(guest).encode(), "missing_lan_dns", "guest receiver receipts")
    guest = json.loads((kit / name).read_bytes())
    guest["probes"][5]["core"]["oldFlows"] = 0
    swap(name, json.dumps(guest).encode(), "absent_held_flow", "held flow")
    guest = json.loads((kit / name).read_bytes())
    guest["probes"][5]["route"] = "A"
    swap(name, json.dumps(guest).encode(), "unstable_luci_id", "LuCI selection and refusal")
    guest = json.loads((kit / name).read_bytes())
    guest["probes"][2]["core"]["generation"] += 1
    swap(name, json.dumps(guest).encode(), "lost_noop", "arm64-24.10.4-full-192.json")
    guest = json.loads((kit / name).read_bytes())
    guest["vm"]["kernelSHA"] = "0" * 64
    swap(name, json.dumps(guest).encode(), "foreign_guest_kernel", "guest kernel or boots")
    guest = json.loads((kit / name).read_bytes())
    guest["vm"]["stopOrders"][1]["timeline"].pop(0)
    swap(name, json.dumps(guest).encode(), "incomplete_stop", "initial stop snapshot")
    guest = json.loads((kit / name).read_bytes())
    guest["vm"]["stopOrders"][1]["timeline"][-1].pop("atReturn")
    swap(name, json.dumps(guest).encode(), "missing_return", "missing stop completion sample")
    guest = json.loads((kit / name).read_bytes())
    guest["vm"]["firewallOnly"]["windows"][0]["firstAfter"]["error"] = "timeout"
    swap(name, json.dumps(guest).encode(), "lost_first_response", "firewall traffic")
    guest = json.loads((kit / name).read_bytes())
    reload_window = guest["vm"]["firewallOnly"]["windows"][1]
    reload_window["rpcEndMs"] -= 1
    swap(name, json.dumps(guest).encode(), "wrong_firewall_clock", "firewall RPC bracket")
    reload_window.pop("rpcBeginMs")
    reload_window.pop("rpcEndMs")
    reload_window["firstAfter"]["ms"] += reload_window["durationMs"]
    swap(name, json.dumps(guest).encode(), "unknown_firewall_overlap", "firewall RPC bracket")
    guest = json.loads((kit / name).read_bytes())
    reload_window = guest["vm"]["firewallOnly"]["windows"][1]
    for p in reload_window["points"]:
        p["ms"] = reload_window["rpcBeginMs"]
        p["durationMs"] = reload_window["durationMs"]
    swap(name, json.dumps(guest).encode(), "no_probe_inside_rpc", "firewall overlap")
    guest = json.loads((kit / name).read_bytes())
    guest["vm"]["clocks"][0]["end"]["guestUs"] *= 2
    swap(name, json.dumps(guest).encode(), "accelerated_guest", "guest clock")
    guest = json.loads((kit / name).read_bytes())
    guest["vm"]["wan"]["samples"][-1]["networkPending"] = True
    swap(name, json.dumps(guest).encode(), "wan_pending", "WAN recovery")
    name = "validation/upgrade/amd64-25.12.6-full-192.json"
    migration = json.loads((kit / name).read_bytes())
    migration["offline"][1]["enabled"] = True
    swap(name, json.dumps(migration).encode(), "disabled_service_started", "disabled migration")
    migration = json.loads((kit / name).read_bytes())
    for side in ("before", "after"):
        migration["steps"][2][side]["settings"] = "b" * 64
    swap(name, json.dumps(migration).encode(), "lost_settings_between_installs", "pending upgrade continuity")
    name = "validation/upgrade/traffic/amd64-25.12.6-router-192.json"
    guest = json.loads((kit / name).read_bytes())
    guest["probes"][14]["ifindex"] += 1
    swap(name, json.dumps(guest).encode(), "unexpected_tun_between_installs", "service changed between package operations")
    guest = json.loads((kit / name).read_bytes())
    guest["vm"]["clocks"][0]["accelerator"] = "tcg"
    swap(name, json.dumps(guest).encode(), "wrong_accelerator", "guest accelerator")
    guest = json.loads((kit / name).read_bytes())
    stamp = guest["vm"]["clocks"][0]["end"]
    stamp["rawBeforeUs"] = stamp["rawAfterUs"] + 1
    swap(name, json.dumps(guest).encode(), "bad_raw_brackets", "raw clock brackets")
    guest = json.loads((kit / name).read_bytes())
    trace = guest["vm"]["stopOrders"][0]["timeline"]
    trace.append({"atMs": trace[-1]["atMs"] + 1, "/sys/class/net/obhod-tun/ifindex": "99"})
    swap(name, json.dumps(guest).encode(), "late_respawn", "TUN reappeared during stop")
    name = "validation/policy/mipsle-25.12.6-router-128.json"
    for label, change, reason in (
        ("table_wrap", lambda d: d["limits"]["2147483648"].update(result="valid"), "table boundary"),
        ("queue_no_positive", lambda d: d["legacy"]["packets"].__setitem__(2, 0), "LAN counters"),
        ("policy_wrong_binary", lambda d: d.update(binary="0"*64), "policy binary"),
        ("policy_selected_wan", lambda d: d["native"]["wan"][-1].update(selected_udp=1), "WAN packets"),
        ("policy_no_reply", lambda d: d["native"]["events"].pop(), "LAN replies"),
        ("policy_no_stop", lambda d: d["stages"].pop(), "policy stages"),
    ):
        policy = json.loads((kit / name).read_bytes())
        change(policy)
        swap(name, json.dumps(policy).encode(), label, reason)
    name = "validation/stops/base.json"
    base = json.loads((kit / name).read_bytes())
    del base["stops"][0]["pressureCPUUs"]
    swap(name, json.dumps(base).encode(), "missing_pressure_sample", "stop load measurement")
    base = json.loads((kit / name).read_bytes())
    base["stops"][0]["pressureCPUUs"] = -1
    swap(name, json.dumps(base).encode(), "negative_pressure_sample", "stop load measurement")
    name = "validation/stops/busy.json"
    busy = json.loads((kit / name).read_bytes())
    busy["stopOnly"] = "false"
    swap(name, json.dumps(busy).encode(), "false_stop_mode", "stops/busy.json")
    if not exp6:
        name = "validation/fallback-pressure/c12-timeout-15.json"
        timeout = json.loads((kit / name).read_bytes())
        timeout["afterRelease"]["network"] = True
        swap(name, json.dumps(timeout).encode(), "wrong_previous_cleanup", "legacy timeout record")
        name = "validation/fallback-pressure/candidate-2.json"
        fallback = json.loads((kit / name).read_bytes())
        trial = fallback["trials"][1]
        trial["startup"] = "FAIL" if trial["startup"] == "PASS" else "PASS"
        swap(name, json.dumps(fallback).encode(), "altered_fallback_startup", "fallback pressure record")
        name = "validation/fallback-pressure/candidate-1-traffic.json"
        ui = json.loads((kit / name).read_bytes())
        ui["first"]["exit"] = "wrong"
        swap(name, json.dumps(ui).encode(), "wrong_fallback_exit", "fallback traffic")
    name = "validation/active-dns/candidate.json"
    dns = json.loads((kit / name).read_bytes())
    row = dns["trials"][0]["h37"]["rows"][10]
    row["seen"][0]["via"] = "direct"
    swap(name, json.dumps(dns).encode(), "wrong_dns_receiver", "DNS exact receiver")
    name = "validation/active-dns/native.json"
    dns = json.loads((kit / name).read_bytes())
    dns["h37"]["rows"].pop()
    swap(name, json.dumps(dns).encode(), "missing_native_dns_case", "DNS case count")
    name = "validation/stop-order/candidate/reload.json"
    reload = json.loads((kit / name).read_bytes())
    reload["success"] = False
    swap(name, json.dumps(reload).encode(), "lost_reload", "scheduled reload result")
    name = "validation/stop-order/service-before/reload.json"
    old = json.loads((kit / name).read_bytes())
    old["after"]["jobBusy"] = False
    swap(name, json.dumps(old).encode(), "lost_reload_conflict", "scheduled reload refusal")
    name = "validation/stop-order/candidate/arm64.json"
    stop = json.loads((kit / name).read_bytes())
    stop["timeline"][0]["/var/lock/obhod-job.lock"] = False
    swap(name, json.dumps(stop).encode(), "missing_scheduled_check", "stop while scheduled check")
    name = "validation/stop-order/before/amd64.json"
    stop = json.loads((kit / name).read_bytes())
    stop["receipt"]["ok"] = True
    swap(name, json.dumps(stop).encode(), "lost_initial_stop_failure", "scheduled stop refused")
    name = "validation/stop-order/candidate/opkg.log"
    tests = (kit / name).read_bytes().splitlines(keepends=True)
    swap(name, b"".join(tests[1:]), "missing_stop_case", "scheduled stop tests")
    if not exp6:
        name = "validation/mipsle-dns/incident.json"
        incident = json.loads((kit / name).read_bytes())
        incident["result"] = "PASS"
        swap(name, json.dumps(incident).encode(), "concealed_dns_failure", "initial MIPSLE DNS failure")
        name = "validation/mipsle-dns/repeat-3.json"
        replacement = kit / "validation/mipsle-dns/repeat-2.json"
        swap(name, replacement.read_bytes(), "reused_dns_report", "independent MIPSLE DNS repetitions")
        name = "validation/mipsle-dns/questions.jsonl"
        lines = (kit / name).read_bytes().splitlines(keepends=True)
        swap(name, b"".join(lines[:-1]), "lost_dns_sample", "MIPSLE DNS sample count")
    name = "validation/dns-filter/opkg/log"
    swap(name, b"".join((kit / name).read_bytes().splitlines(True)[1:]),
         "missing_filter_case", "DNS filter coverage")
    name = "validation/pairs/linux-amd64/full/AB/native-B-3.json"
    for label, change in (
        ("wrong_held_digest", lambda d: d["updates"]["transfers"][1].update(sha256="0"*64)),
        ("omitted_churn_point", lambda d: d["samples"].pop(7)),
        ("unmatched_latency", lambda d: d["updates"]["ackMs"].update(p95=0)),
        ("unmatched_throughput", lambda d: d["after"]["bulk"]["mibSec"].update(p50=1e10)),
    ):
        trial_data = json.loads((kit / name).read_bytes())
        change(trial_data)
        swap(name, json.dumps(trial_data).encode(), label, "native-B-3.json")
    name = "validation/pairs/linux-amd64-raw/router/AB/native-A-1.json"
    for label, field, value in (("raw_clock_changed", "hostClock", "CLOCK_MONOTONIC"),
                                ("raw_clock_missing_interval", "perfElapsedMs", 0),
                                ("raw_stats_from_another_harness", "benchstats", "0"*64)):
        trial_data = json.loads((kit / name).read_bytes())
        trial_data[field] = value
        swap(name, json.dumps(trial_data).encode(), label, "raw comparison clock")
    trial_data = json.loads((kit / name).read_bytes())
    trial_data["startedUtc"] = json.loads((kit / name.replace("AB/", "BA/")).read_bytes())["startedUtc"]
    swap(name, json.dumps(trial_data).encode(), "reused_comparison_time", "comparison order")
    name = "validation/retention/windows-full.json"
    retained = json.loads((kit / name).read_bytes())
    retained["samples"].pop(10)
    swap(name, json.dumps(retained).encode(), "omitted_resource_sample", "retention phases")
    retained = json.loads((kit / name).read_bytes())
    retained["samples"][-1]["seconds"] = retained["samples"][-2]["seconds"] + .1
    swap(name, json.dumps(retained).encode(), "short_rest", "retention final rest")
    retained = json.loads((kit / name).read_bytes())
    retained["samples"][1]["handleTypes"] = {}
    swap(name, json.dumps(retained).encode(), "missing_object_types", "retention handles")
    name = "validation/reference-retention/linux-router.json"
    retained = json.loads((kit / name).read_bytes())
    retained["growth"]["inLoad"]["p95"] += 1
    swap(name, json.dumps(retained).encode(), "altered_fd_distribution", "resource trend")
    retained = json.loads((kit / name).read_bytes())
    retained["growth"]["midToEnd"] += 1
    swap(name, json.dumps(retained).encode(), "unmatched_fd_growth", "resource trend")
    name = "validation/long-streams/b.jsonl"
    rows = (kit / name).read_bytes().splitlines(keepends=True)
    for i, line in enumerate(rows):
        receipt = json.loads(line)
        if receipt["event"] == "sample" and receipt["phase"] == "retired":
            receipt["go"]["heldOutbounds"] = 1
            rows[i] = (json.dumps(receipt) + "\n").encode()
            break
    swap(name, b"".join(rows), "unreleased_streams", "long stream generation")
    name = "validation/long-streams/a.jsonl"
    rows = (kit / name).read_bytes().splitlines(keepends=True)
    for i, line in enumerate(rows):
        receipt = json.loads(line)
        if receipt["event"] == "bulk":
            receipt["digests"][0] = "1" * 64
            rows[i] = (json.dumps(receipt) + "\n").encode()
            break
    swap(name, b"".join(rows), "damaged_long_download", "long stream payload")
    name = "validation/soak/report.json"
    report = json.loads((kit / name).read_bytes())
    report["wallSec"] += 86400
    swap(name, json.dumps(report).encode(), "wrong_wall_duration", "soak clocks")
    name = "validation/soak/events.jsonl"
    events = [json.loads(line) for line in (kit / name).read_bytes().splitlines()]
    streams = next(e for e in events if e["event"] == "cohorts")
    streams.update(expected="0"*64, digests=["0"*64]*4)
    swap(name, b"".join((json.dumps(e) + "\n").encode() for e in events),
         "fabricated_cohort", "soak downloads")
    path = folder / "validation/behavior/windows/staging.json"
    path.unlink()
    verify(folder, "missing_report", "unexpected or missing file")
    verify(kit, "original_after")
    return results


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("kit", type=Path)
    cli.add_argument("scratch", type=Path, help="writable parent outside the kit with space for a full copy")
    cli.add_argument("--exp6", action="store_true", help="verify the exp.6 template and inputs")
    arguments = cli.parse_args()
    root, parent = arguments.kit.resolve(), arguments.scratch.resolve()
    require(not parent.is_relative_to(root), "use a separate scratch directory")
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        print(json.dumps(trial(root, Path(temporary), arguments.exp6), indent=2))
