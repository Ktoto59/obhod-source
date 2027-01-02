#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline reader for the 0.2.0 experimental bundle. No execution of kit files.

The delivery step replaces @INDEX@ below with the hash of the complete index.
For independent verification compare the entry point itself against the hash
in the accompanying report. Local checksums do not authenticate a publisher.
"""
from collections import Counter
from datetime import datetime
from functools import lru_cache
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
from math import ceil, isfinite
from pathlib import Path, PurePosixPath
import re
import stat
from statistics import mean, median
import sys
import tarfile

ROOT = Path(__file__).resolve().parent
INDEX = "@INDEX@"
VERSION = "0.2.0-experimental"
BUILD = "0.2.0-exp.5"
CLIENT = "0.1.21.15"
EXP6 = BUILD == "0.2.0-exp.6"
# The trusted build selects the revision. Never take expected digests or
# required tests from a manifest read out of the directory under test.
if EXP6:
    CORE_SOURCE = "706958b4338e218b8518fbce1f9e342d36e22093cf16da0102a3726c6297c45a"
    CORE_FILES = 441
    CLIENT_SOURCE = "1242ca5ccd0d767537213f36d3e7e0c91e3bc687cefd6c49b2f0d0978a249ee4"
    PORTABLE = "Obhod-0.19.0-native.8-amd64.exe"
    INSTALLER_SHA = "ea363b89082a9f3205c5fef625b8c8a65d77917826e75176b58e32751bbf0b54"
    PAYLOAD_SHA = "68b021a6f199583e2153eb3d6f435d50775fe51d7a2eae389797eb4a342e24ff"
    PACKAGE_REVISION = {"router": 19, "full": 20}
    WRITER_SYNC = "8f0766bfcbb949cec9e6a36a24ebbe21af825d02851f4ea0149ff069c076f779"
    WRITER_CLOSING = "89a528d565f24ac2db34a83d4cd06505b323faeb00f2323d360dc23af06d5f1d"
    CORPUS_HASH = "8a1e52b95ea0c97c9281f7ecf81d8a3bfcbe46c109bd2ee74b1296464bd991a2"
    CORPUS_SIZE = 832
else:
    CORE_SOURCE = "d860e65ff7696299bf35c2c2752c58e400c11fc596197cb14c9e0d575a278ce4"
    CORE_FILES = 427
    CLIENT_SOURCE = "f7b9e1fbefb18c473bc0130431413e0e4748a65d35083a93c4a3618daef7b8f8"
    PORTABLE = "Obhod-0.19.0-native.7-amd64.exe"
    INSTALLER_SHA = "df4a2ca9caa2365a5dffda6a170270535189c8e08d4c5068fd61ebd08a6f4b4a"
    PAYLOAD_SHA = "4eb6896ed88d5bb22bc0482ebcbcbec373109ab41cf0217f2a5309b85c032513"
    PACKAGE_REVISION = {"router": 15, "full": 16}
    WRITER_SYNC = "556811032b0f18f2a1085b904c5f635f51d188044453c1e184e1d982c81f95fa"
    WRITER_CLOSING = "068e19989074068cc33084d4da0e02890b7e43721d143e86f8f54475fbc30185"
    CORPUS_HASH = "30223d1834dc161a2caf84d26d8d077391048ba3cf379aa25d106b35e76e21dc"
    CORPUS_SIZE = 801
TAGS = {"minimal": "", "standard": "with_utls", "router": "with_utls,with_quic",
        "full": "with_utls,with_gvisor,with_quic,with_wireguard,with_awg"}
ARCH = {"mipsel_24kc": "mipsle", "x86_64": "amd64", "aarch64_generic": "arm64",
        "aarch64_cortex-a53": "arm64"}
TARGETS = ("linux-amd64", "windows-amd64", "linux-arm64", "linux-mipsle")
# Frozen tree a3b254d464d0091ceb2aa89b5b65511e957a6149. Never infer
# a required platform, profile or test from the files that happen to remain.
CORES_EXP5 = {
    "minimal/windows-amd64": "591b641b0688706a34e8785384aa17ec9645141746c5172c7fd3dc7bbd288b8d",
    "minimal/linux-amd64": "4e5ce2cd136264ff9c654ae91dcb8d45153409d48c7545159b53827aebf7737c",
    "minimal/linux-arm64": "7d838a8325db2ce63fe60b40ebe8675b4b42abd9861740d2d8589a320e264e94",
    "minimal/linux-mipsle": "c944ebc046ae1c20c778cd25e1f4f0e34ff679db75fbd8f7e513a07e2a19a1cb",
    "standard/windows-amd64": "9412306981ca46f176c678fe83fe69e4e30255b40b465203bd6a266d592d3717",
    "standard/linux-amd64": "2310413d55881469d8275a0bb30842cb3b7c768023b1fba2ac09f27e882b03e7",
    "standard/linux-arm64": "3618030d856d69bebff64d321c517952023fabd4c3e5e3fbd8319d9d153b6896",
    "standard/linux-mipsle": "c365b7c26ef46b23e15cc47f4b9d1b106fcbcf1bfa557e64e3cc4e2b6a986178",
    "router/windows-amd64": "765731a1db01c9ac6515bbde426ec1586ad6afea8549af41864280aeca220868",
    "router/linux-amd64": "f968ea456e4c737696f39857c21ba09014d9dfb69950af48223d7d4f33750653",
    "router/linux-arm64": "d0cd9827d29d441c7747b8673fe00303f2d08005dd92a372698071df63b571e9",
    "router/linux-mipsle": "55662c032c5eac9baa4dc159e3f8515e2dc586862d8f040b76f720ae04f7cad4",
    "full/windows-amd64": "e10e5a1afbc0f9cc97f11bc7ae7afe85ce63b58f738de8d082f795a296b375fd",
    "full/linux-amd64": "1d3d01f14c6d273b88e41a502bba933805696a33d9864f77078a00ccecbd8c7b",
    "full/linux-arm64": "9c3e925bdefcd6e913f39241f9324d7d1a324426f1ced024a3266782052bd32a",
    "full/linux-mipsle": "ac793986aee117f618e3f121b4800e7b8c84442725ba2dacfd92d2fea41b16b0"
}
# Frozen tree 9fea0513fbbc3b04aa3f397549df7d10246393d5.
CORES_EXP6 = {
    "minimal/windows-amd64": "5346ddd104856de0fb35251c7e36970f13e8f6d6666f3f6feb56afcc6e609a43",
    "minimal/linux-amd64": "d15a63dcceb7dded15d42a8858ed04cda811ef4d7622e4144c1146e80f5ee9f9",
    "minimal/linux-arm64": "9a25247dc9b84685df6604d7736b8fba6752c90cb2a4a4d1610b650b65b1eaaa",
    "minimal/linux-mipsle": "7593f9840bf0e8b67acf8987b7951b7abbe39031d3c4ac8b30de0748c44c3fa0",
    "standard/windows-amd64": "51e551cefa0268c49ac7543966c2397f461989bce7db5ba093ff94681017fada",
    "standard/linux-amd64": "227b01b6389c35114f976390b0fd456fe7a068c32f9ef8a7e292bf9c25bb37db",
    "standard/linux-arm64": "3b02cdbc1491decea3cef6ded8100829936a88f3e2bdbfbbfa43e161499d18b4",
    "standard/linux-mipsle": "ec2d89a853adc00aaf302025961b61850985201495ac97a3fc61f25e6bef6476",
    "router/windows-amd64": "ab3860c5da8c6dc593467a6dfb600b32c3e20442993273f3c1b92e7f2aac97dd",
    "router/linux-amd64": "d9a27bc2df624f43163b0ba062fe962628afd118857d6d4846bca54f735ca1a6",
    "router/linux-arm64": "9bfa98c2d4a2788c1da849f4262670a786772a0f581ac687a0e5bc02da7feefb",
    "router/linux-mipsle": "6d0eac4f6a9deff761034b034f72505f8d5f4dac19150c54eb7a1fb88d3c1bdf",
    "full/windows-amd64": "3c606daea051121b905afe9ee542895535fb62d69228646aa16a15608838fffd",
    "full/linux-amd64": "93c1f70eee7ff473146e53e0f5e332cf999ab5e09b2f287566d173cc575685d3",
    "full/linux-arm64": "c05f8c0a3b7f78485d5c1fee5aaf93a3815bdcf5d378d5e3313126ba05320353",
    "full/linux-mipsle": "5473d84558ee84d14143a5b26170f0176e54f4984744666aedeba20ff6289885"
}
CORES = CORES_EXP6 if EXP6 else CORES_EXP5
HEX = re.compile(r"[a-f0-9]{64}")
REPORTS = ROOT / "validation"
PACKAGES = ROOT / "packages"


def need(condition, label):
    if not condition:
        raise ValueError(str(label))


def unique(rows):
    result = {}
    for key, value in rows:
        need(key not in result, f"duplicate key {key!r}")
        result[key] = value
    return result


def invalid_constant(token):
    raise ValueError(f"invalid JSON value {token}")


def decode(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)


def read(path):
    return decode(path.read_bytes())


def sha(path):
    # Test copies can change between checks, even within one interpreter.
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
        return digest.hexdigest()


def valid_name(name):
    parts = PurePosixPath(name).parts
    need(parts and not name.startswith("/") and "\\" not in name and ":" not in name
         and ".." not in parts and "/".join(parts) == name, f"invalid path {name!r}")


def sums(path):
    return parse_sums(path.read_text(encoding="utf-8").splitlines(), path)


def parse_sums(lines, source):
    pairs = []
    for line in lines:
        digest, name = line.split("  ", 1)
        valid_name(name)
        need(HEX.fullmatch(digest), source)
        pairs.append((name, digest))
    return unique(pairs)


def inventory(root):
    result = set()
    for f in root.rglob("*"):
        details = f.lstat()
        need(not stat.S_ISLNK(details.st_mode) and
             not (getattr(details, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT), f)
        if not stat.S_ISDIR(details.st_mode):
            need(stat.S_ISREG(details.st_mode), f)
            result.add(f.relative_to(root).as_posix())
    need(len({name.casefold() for name in result}) == len(result), "ambiguous filenames")
    return result


def check_index():
    index = ROOT / "SHA256SUMS"
    actual = inventory(ROOT)
    need(sha(index) == INDEX, "index differs from the published verifier")
    entries = sums(index)
    need(set(entries) == actual - {"SHA256SUMS", "verify.py"}, "unexpected or missing file")
    for guide in ("README.md", "ROLLBACK.md"):
        need(guide in entries and BUILD in (ROOT / guide).read_text(encoding="utf-8"), guide)
    for name, digest in entries.items():
        need(sha(ROOT / name) == digest, name)
    return len(entries)


def check_sums(folder, count):
    entries = sums(folder / "SHA256SUMS")
    need(len(entries) == count and set(entries) == inventory(folder) - {"SHA256SUMS"}, folder)
    for name, digest in entries.items():
        need(sha(folder / name) == digest, name)
    return entries


def binary(key):
    return ROOT / "matrix" / key / ("obhod-core.exe" if "windows" in key else "obhod-core")


def check_matrix():
    rows = []
    for line in (ROOT / "matrix/manifest.txt").read_text(encoding="ascii").splitlines():
        key, name, size, digest = line.split()
        rows.append((key, (name, int(size), digest)))
    manifest = unique(rows)
    need(set(manifest) == set(CORES) == {f"{p}/{t}" for p in TAGS for t in TARGETS}, "matrix")
    for key, expected in CORES.items():
        path = binary(key)
        folder = path.parent
        need(sha(path) == expected and manifest[key] == (path.name, path.stat().st_size, expected), key)
        need(sums(folder / "SHA256SUMS") == {path.name: expected}, key)
        need((folder / "tags.txt").read_text().strip() == TAGS[key.split("/")[0]], key)
        version = (folder / "version.txt").read_text(encoding="utf-8")
        need("go1.26.10" in version and "CGO_ENABLED=0" in version, key)
    notices = PACKAGES / "notices"
    modules = read(notices / "modules.json")
    need(set(modules) == set(CORES) and all(modules.values()), "module inventory")
    for name in ("NOTICE", "COPYING", "THIRD-PARTY.txt", "WINTUN-LICENSE.txt"):
        need((notices / name).stat().st_size > 0, name)


def check_sources():
    folder = PACKAGES / "clients"
    entries = check_sums(folder, 5)
    client_tree = "obhod-clients-" + VERSION
    core_tree = "obhod-core-" + VERSION
    need(set(entries) == {"amnezia-box-57276220a20679cad762c9644f6abdaf39ab7688-source.zip",
                          "client-changes.json", "openwrt.patch", "windows.patch",
                          client_tree + "-source.tar.gz"}, "client sources")
    changes = read(folder / "client-changes.json")
    need(entries[client_tree + "-source.tar.gz"] == CLIENT_SOURCE, "client archive")
    for profile in ("windows", "openwrt"):
        need(changes[profile] and entries[profile + ".patch"] != hashlib.sha256(b"").hexdigest(), profile)
    with tarfile.open(folder / (client_tree + "-source.tar.gz"), mode="r:gz") as arc:
        members = unique((m.name.removeprefix(client_tree + "/"), m) for m in arc.getmembers())
        for name, info in members.items():
            valid_name(name)
            need(info.isfile() and info.name == client_tree + "/" + name, info.name)
        index = arc.extractfile(members["CLIENT-SHA256SUMS"]).read().decode().splitlines()
        stored = parse_sums(index, "client source index")
        need(set(stored) == set(members) - {"CLIENT-SHA256SUMS"}, "client archive contents")
        for name, expected in stored.items():
            need(hashlib.sha256(arc.extractfile(members[name]).read()).hexdigest() == expected, name)
        for name in ("etc/init.d/obhod", "usr/libexec/obhod/run-native", "usr/libexec/rpcd/obhod",
                     "usr/libexec/obhod/run", "usr/libexec/obhod/dns", "usr/libexec/obhod/control"):
            need(members["openwrt/obhod/files/" + name].mode == 0o755, name)
        for group in changes.values():
            for name, detail in group.items():
                need(detail["after"] == stored[name], name)
    if EXP6:
        need(stored["test/failover-dns-runtime.test.js"] ==
             read(REPORTS / "dns-port/incident.json")["test"] ==
             "ac069a5172a8fb925f2e2f525f4d99ee47fd92364ad36b0db46a84f3a8b3a386", "DNS fixture input")
    core, expected = {}, None
    executables = {"BUILD.sh", "REBUILD-ADAPTERS.sh"}
    executables |= {"obhod-core/scripts/" + n + ".sh" for n in
                    ("build", "build-router-check", "build-wire-peer", "matrix", "test-build")}
    archive = PACKAGES / (core_tree + "-source.tar.gz")
    need(sha(archive) == CORE_SOURCE,
         "core archive")
    with tarfile.open(archive, mode="r|gz") as arc:
        for entry in arc:
            name = entry.name.removeprefix(core_tree + "/")
            valid_name(name)
            need(entry.isfile() and entry.name == core_tree + "/" + name and name not in core, name)
            need(entry.mode == (0o755 if name in executables else 0o644), name)
            with arc.extractfile(entry) as stream:
                if name == "SHA256SUMS":
                    need(expected is None, "duplicate source sums")
                    expected = parse_sums(stream.read().decode().splitlines(), name)
                else:
                    h = hashlib.sha256()
                    for block in iter(lambda: stream.read(1 << 20), b""):
                        h.update(block)
                    core[name] = h.hexdigest()
    need(len(core) == CORE_FILES and expected == core, "core source contents")
    if EXP6:
        need(core["obhod-core/internal/core/engine.go"] ==
             "6224dfd4ca5da43ca807885ebb54c63b7d14ab217635957e3bcb3ac5fcda5988" and
             core["obhod-core/internal/core/network_test.go"] ==
             "140728c31c43e68a0830423a4fd57bd3192ee309986dedb7fe4ed8be6ec55a27",
             "reconcile operation sources")
    need(executables | {"obhod-core/go.mod", "obhod-core/go.sum", "obhod-core/cmd/obhod-core/main.go"}
         <= core.keys(), "missing core sources or builder")
    for name in ("obhod-core/COPYING", "obhod-core/NOTICE", "obhod-core/WINTUN-LICENSE.txt",
                 "modules.json", "THIRD-PARTY.txt"):
        need(core[name] == sha(PACKAGES / "notices" / Path(name).name), name)
    return stored


def check_rebuild():
    folder = REPORTS / "rebuild"
    need(sha(folder / "matrix.txt") == sha(ROOT / "matrix/manifest.txt"), "replayed binaries")
    comparisons = (folder / "compare.log").read_text().splitlines()
    expected = {"PASS " + binary(k).relative_to(ROOT / "matrix").as_posix() for k in CORES}
    need(len(comparisons) == len(expected) and set(comparisons) == expected, "binary comparisons")
    for kind in ("openwrt", "windows"):
        need(sha(folder / (kind + ".sha256")) == sha(PACKAGES / kind / "SHA256SUMS"),
             "replayed " + kind)
    windows = read(folder / "rebuild.json")
    need(windows["result"] == "PASS" and windows["emptyCaches"] and windows["installedSources"] == 333
         and windows["source"] == sha(PACKAGES / "clients" / ("obhod-clients-" + VERSION + "-source.tar.gz"))
         and windows["portable"] == sha(PACKAGES / "windows" / PORTABLE)
         and windows["asar"] == sha(PACKAGES / "windows/win-unpacked/resources/app.asar"), "Windows rebuild")


def check_openwrt(client_files):
    folder = PACKAGES / "openwrt"
    sums_by_name = check_sums(folder, 21)
    rows = read(folder / "packages.json")
    audit = read(REPORTS / "package-audit.json")
    need(audit["result"] == "PASS" and len(rows) == 20, "OpenWrt package checks")
    expected = {f"{name}/client/all" for name in ("obhod", "luci-app-obhod")}
    expected |= {f"obhod-core-native/{profile}/{arch}" for profile in ("full", "router") for arch in ARCH}
    need(set(audit["pairs"]) == expected, "package coverage")
    packages = unique((row["filename"], row) for row in rows)
    need(set(packages) == set(sums_by_name) - {"packages.json"}, "OpenWrt package inventory")
    seen = set()
    for key, pair in audit["pairs"].items():
        name, profile, arch = key.split("/")
        versions = pair["versions"]
        files = pair["files"]
        need(pair["installedBytes"] == sum(item["size"] for item in files.values()), key)
        if profile == "client":
            need(set(versions) == {CLIENT + "-1", CLIENT + "-r1"}, key)
            if name == "obhod":
                for worker in ("usr/libexec/obhod/run-native", "usr/libexec/obhod/run", "usr/libexec/obhod/dns",
                               "usr/libexec/obhod/control", "usr/libexec/obhod/inspect.uc", "usr/libexec/rpcd/obhod"):
                    need(files[worker]["mode"] == "0o755" and
                         files[worker]["sha256"] == client_files["openwrt/obhod/files/" + worker], worker)
                need(files["usr/share/obhod/version"]["sha256"] ==
                     hashlib.sha256((CLIENT + "\n").encode()).hexdigest(), key)
        else:
            revision = PACKAGE_REVISION[profile]
            need(set(versions) == {f"0.2.0-{revision}", f"0.2.0-r{revision}"}, key)
            digest = CORES[f"{profile}/linux-{ARCH[arch]}"]
            core = files["usr/bin/obhod-core"]
            need(core["mode"] == "0o755" and core["sha256"] == digest, key)
        for doc in (("LICENSE" if profile == "client" else "COPYING"), "NOTICE"):
            need(any(file.endswith("/" + doc) for file in files), key + " " + doc)
        releases = set()
        for item, expected_hash in pair["packages"].items():
            row = packages[item]
            suffix = Path(item).suffix
            need(item not in seen and suffix in (".apk", ".ipk"), item)
            need(row["bytes"] == (folder / item).stat().st_size and
                 sums_by_name[item] == row["packageSHA256"] == expected_hash, item)
            need(Path(item).name.startswith(name + ("-" if suffix == ".apk" else "_")) and
                 row["arch"] == arch and row["profile"] == profile, item)
            need(row["release"] == ("25.12" if suffix == ".apk" else "24.10"), item)
            if profile != "client":
                need(row["build"] == BUILD and row["tags"] == TAGS[profile]
                     and row["sha256"] == digest and row["installedBytes"] == pair["installedBytes"], item)
            seen.add(item)
            releases.add(row["release"])
        need(releases == {"24.10", "25.12"} and len(pair["packages"]) == 2, key)
    need(seen == set(packages), "unverified packages")
    return rows


def check_windows():
    folder = PACKAGES / "windows"
    sums_by_name = check_sums(folder, 88)
    portable = read(REPORTS / "portable.json")
    payload = portable["files"]
    need(portable["result"] == "PASS" and portable["installer"] == sums_by_name[PORTABLE]
         and portable["count"] == len(payload) == 85, "portable")
    # Pin both PE images. A rollover of electron-builder's default copyright
    # once changed a single resource byte while preserving the entire ASAR.
    need(sums_by_name[PORTABLE] == INSTALLER_SHA and
         payload["Обход.exe"] == PAYLOAD_SHA,
         "Windows PE identity")
    raw = folder / PORTABLE
    with raw.open("rb") as stream:
        stream.seek(portable["offset"])
        digest = hashlib.sha256()
        remaining = portable["size"]
        need(remaining > 0 and 0 <= portable["offset"] < raw.stat().st_size, "payload range")
        while remaining > 0:
            part = stream.read(min(remaining, 1 << 20))
            need(part, "truncated payload")
            digest.update(part)
            remaining -= len(part)
        need(raw.stat().st_size == stream.tell() + portable["tail"] and
             digest.hexdigest() == portable["payload"], "portable payload")
    for name, digest in payload.items():
        need(digest == sums_by_name["win-unpacked/" + name], name)
    for label, profile, suffix in [("full", "full", ""), ("proxy", "router", "-proxy")]:
        binary_hash = CORES[profile + "/windows-amd64"]
        need(payload["resources/runtime/obhod-core" + suffix + ".exe"] == binary_hash, label)
        cap = read(folder / ("native" + suffix + "-capabilities.json"))
        need(cap["build"] == BUILD and cap["version"] == VERSION and cap["ipc"] == cap["schema"] == 1
             and cap["arch"] == "amd64" and cap["os"] == "windows", label)
        report = read(REPORTS / "ui" / (label + ".json"))
        need(report["result"] == "PASS" and report["host"] == "electron-asar"
             and report["flavor"] == label and report["binary"] == binary_hash, label)
        need(report["asarSha256"] == payload["resources/app.asar"] and
             report["legacySha256"] == payload["resources/runtime/sing-box.exe"], "ASAR or legacy")
        counts = [dict(ip=i, route=i, dns=i) for i in range(3)]
        expected = [dict(backend=b, automatic=counts[i], manual=counts[i + 1])
                    for i, b in enumerate(("native", "sing-box"))]
        need(report["diagnostics"] == expected and report["diagnosticsCleared"] is True and
             all(type(n) is int for d in report["diagnostics"] for k in ("automatic", "manual")
                 for n in d[k].values()), (label, "manual diagnostics"))
        for key in ("cliAndTray", "restartRollback", "legacyTraffic", "rawConflict"):
            need(report[key] is True, key)
        for key, mark, exit_name in [("download", "beforeSave", "A"), ("backgroundDownload", "beforeRefresh", "B")]:
            transfer = report[key]
            need(transfer["exit"] == exit_name and transfer["bytes"] == 2097152 and transfer[mark] == 65536 and
                 transfer["sha256"] == "e2ea1506ef8e709d015f39a49ab372d56e2f0fefd8a847ee1ee8183434642471", key)
        recovery = report["protectedRecovery"]
        need(recovery["restored"] and recovery["safeStorage"] and recovery["rejected"] == 4
             and recovery["oldFlavor"] == "full", "offline profile recovery")
        need(report["resumeMethod"] == "handler-only", "resume evidence")
        if label == "proxy":
            need(report["proxy"] == "mock settings, live Windows HTTP", "system proxy coverage")
            need(report["nativeProxyCycles"] == {"writes": 2, "restores": 2} and
                 report["totalProxyCycles"] == {"writes": 3, "restores": 3}, "proxy lifecycle")
        need(report["seen"][-1] == {"label": "A", "resource": "/legacy-after-return"}, label)


STREAM = "91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938"
SUITES = {
    "linux-minimal": "8a170a59d44abfa6ac1128e7399f7010d5dc940cdef294467b8d30233993ec9e",
    "windows-minimal": "3281d7f22cc53a4a70481741362aa2c82f582fef9f699fb846db796c4399b85a",
    "linux-full": "3a6072504390f62d99afbc2392a1b592662f2c0c91be8f9d2106d1d79ea08dda",
    "windows": "4e6c83d94321d913207ba66cb0e658f36bfe426a7f14f22dc1fd6db3b0873a46",
    "linux-race": "3a6072504390f62d99afbc2392a1b592662f2c0c91be8f9d2106d1d79ea08dda",
    "windows-race": "4e6c83d94321d913207ba66cb0e658f36bfe426a7f14f22dc1fd6db3b0873a46",
    "client": "93d14961eae505eb10138906aae5f0919267d9bf785be654bdcb67e206598278"
}
EXP6_ADDED_TESTS = {
    "core.TestExistingFlowsOnApply",
    "proxy.TestMixedBufferedLifecycle",
    "proxy.TestMixedListenerEndsWithIdleClient",
    "proxy.TestMixedTransientAccept",
    "vision.TestVisionEstablishedTransition",
}
PROTOCOLS = {
    "full-protocols": "59e194f7338dd0d62fc5e807f4547cbc3ad554bb338368ce71e471337f67789d",
    "full-tls": "74c9077319a3b426611585ac0bd696e3aa0b9b4f99d6ffd979934f1eb52b7304",
    "minimal-protocols": "4a9ffb8d9dfe91a560d324b91910cfd23523b4b29af8f616c5522c3abfa2d8f9",
    "router-protocols": "59e194f7338dd0d62fc5e807f4547cbc3ad554bb338368ce71e471337f67789d",
    "router-tls": "74c9077319a3b426611585ac0bd696e3aa0b9b4f99d6ffd979934f1eb52b7304",
    "standard-protocols": "acc23b964ca64e20a7d1e5a44c7dd12e407eb3bcfae710916f2e875033d84ad3",
    "standard-tls": "74c9077319a3b426611585ac0bd696e3aa0b9b4f99d6ffd979934f1eb52b7304"
}
FUZZ = {"config-Parse", "config-SchemaView", "ruleset-SRS", "core-Index", "control-Inotify",
        "vision-VisionFrames", "persist-ObjectPrefix", "transport-GRPC", "proxy-SocksDatagram"}


def names_digest(names):
    return hashlib.sha256(("\n".join(sorted(names)) + "\n").encode()).hexdigest()


def check_corpus(folder, *, expected_hash=CORPUS_HASH, expected_count=CORPUS_SIZE):
    """Read only canonical Go inputs. Never extract files from the delivered kit."""
    archive = folder / "corpus.tar.gz"
    need(sha(archive) == expected_hash, "corpus archive")
    manifest = (folder / "corpus.txt").read_text(encoding="utf-8").splitlines()
    inventory, inputs = [], {}
    prefix = "fuzz/github.com/Ktoto59/obhod-source/obhod-core/internal/"
    with tarfile.open(archive, mode="r|gz") as arc:
        for entry in arc:
            if entry.isdir():
                continue
            need(entry.isfile() and entry.name.startswith(prefix) and entry.size <= 1 << 16, "corpus entry")
            pkg, test, name = entry.name.removeprefix(prefix).split("/")
            key = (pkg, test, name)
            need(test.startswith("Fuzz") and f"{pkg}-{test[4:]}" in FUZZ and key not in inputs, "corpus case")
            raw = arc.extractfile(entry).read()
            digest = hashlib.sha256(raw).hexdigest()
            need(name == digest[:16] and raw.startswith(b"go test fuzz v1\n"), "corpus contents")
            inputs[key] = raw
            inventory.append(f"{digest}  {entry.name}")
    need(sorted(manifest) == sorted(inventory) and len(inputs) == expected_count, "corpus manifest")
    return inputs


def check_client_runs(runs):
    failed = [
        "FakeIP keeps TCP/UDP on the selected tunnel without SNI and preserves names across core restarts",
        "router keeps a delayed domain on its proxy and leaves unrelated traffic direct",
    ]
    if EXP6:
        incident = read(REPORTS / "dns-port/incident.json")
        old_log = "687b9333cfc7f71382e89d0733969f2eb64c839837c42d34da687f10bbb322ec"
        need(incident["result"] == "FAIL" and incident["excluded"] == {"tcp": 0, "udp": 1} and
             incident["bind"] == {"tcp": "bound", "udp": "EACCES"} and incident["log"] == old_log and
             incident["runtime"] == "00302b3785ee7f3f896df4d027707543202d082300e60719a51b21f5fc9a5917" and
             sha(REPORTS / "dns-port/incident.json") == "da951e29b6608ec540417221f724f51966862e6b921d8f18eb3fe03ce1768888",
             "DNS fixture bind failure")
        need(sha(REPORTS / "dns-port/ports.patch") ==
             "9247b37d8fc4cdcaafb07867a4d9dca0058d64228470d7f9e8478185daeb282e", "DNS fixture patch")
        fixture = REPORTS / "dns-port/result.json"
        need(read(fixture) == {"faultModes": 5, "live": 64, "result": "PASS"} and
             sha(fixture) == "fa882b1f692b0a1e9a7e2d0022cdf7ec2a97101af2cb29787365ae8a25a6513a", "DNS fixture binds")
        original = [{"result": "FAIL", "log": old_log, "failed": [
            "DoH survives switching TCP-only HTTP tunnels and fails closed when both are down"]}]
        original += [{"result": "PASS", "log": digest} for digest in (
            "986d624ae64592cc0ce73a55e058988d0845b4d74e56e9d68252c217435c628e",
            "69a08047d8162f8a40b78f2c8ff61a1c18718cbabaa17d31790bda0e5a032afa",
            "8a21782a73eba7dd55f7bafe2cd53d682cb43dba7eb920771a843bab5c7f58a0",
        )]
        need(runs.get("original") == original, "original DNS fixture outcomes")
        failed.append("urltest switches to a healthy proxy and fails closed when both proxies stop")
        parallel = "a769060740c4a116d08404b472810e4030ed049df4fadf28def3f9e14517f6e6"
        isolated = (
            "3ced510cc5be22f8ffa8ad094e5076433feec03b599161b9eae3b8944b2e54a7",
            "7fad25b0485362e97527ff9187d30437cb976ccab1af267fce35bcb26da7d0ab",
            "c96da8ffe404638d5b2844116743bc4cb0b519f6e2a90ad84b67a8067b0997e3",
        )
        current = "266030761f89489133a23713cce082490431ee2b0184bf45c6a8dc159cc4c791"
    else:
        parallel = "4797d5d15e86d6bacf34f1208ae1039334a5e809a2ab6a9d0de65e2eea71c6f3"
        isolated = (
            "0657d44ade84867be449c176967ff03a091499aa31f825e692670a69d54f6e31",
            "8a89f8c19868af04bc4a49ce46c75f0c0d51e90607d4e7b9b295cfb28b3a3767",
            "651d24a869d469454a96b4679105c71b33f9d86756d652caf4d17e652afebb3f",
        )
        current = "079d393d65b85e7a6361c7bbf10810d71990d83e272f0622b00768d8192d3bf5"
    need(runs["parallel"] == {"result": "FAIL", "failed": failed, "log": parallel},
         "parallel client launch history")
    need(runs["isolated"] == [{"result": "PASS", "log": digest} for digest in isolated], "isolated client tests")
    need(runs.get("current") == {"result": "PASS", "log": current}, "candidate client tests")


def check_suites():
    inventory_report = read(REPORTS / "inventory.json")
    check_client_runs(inventory_report["clientRuns"])
    suites = inventory_report["suites"]
    need(inventory_report["result"] == "PASS" and set(suites) == set(SUITES), "missing suite")
    live = {"live Control D p2 DoH keeps its filtering answer", "live TLS-verified DoH exchanges to the four fixed IPs"}
    for name, suite in suites.items():
        cases = suite["retained"] + suite["added"]
        need(not suite["removed"] and not suite["changed"] and
             len(suite["retained"]) == suite["original"] and len(cases) == suite["candidate"], name)
        if EXP6 and name != "client":
            need(EXP6_ADDED_TESTS <= set(suite["added"]) and len(cases) == len(set(cases)),
                 f"test names changed in {name} (missing or duplicate regression)")
            cases = [test for test in cases if test not in EXP6_ADDED_TESTS]
        need(names_digest(cases) == SUITES[name], f"test names changed in {name}")
        if name == "client":
            need(names_digest(suite["retained"]) == "a75e23eace87aae6c6401245bbdcd3baad78d90da98e99a93d95c6bc2c14d1ea",
                 "client test history")
        need(set(suite["skipped"]) == (live if name == "client" else set()), name)
    folder = REPORTS / "parsers"
    fuzz = read(folder / "results.json")
    need(fuzz["result"] == "PASS" and set(fuzz["fuzz"]) == FUZZ, "fuzz coverage")
    inputs = check_corpus(folder)
    counts = Counter(f"{pkg}-{test[4:]}" for pkg, test, _ in inputs)
    replay = read(folder / "replay/summary.json")
    execution = folder / "replay/test.jsonl"
    need(replay["result"] == "PASS" and replay["total"] == len(inputs)
         and replay["perTest"] == Counter(test for _, test, _ in inputs)
         and replay["source"] == CORE_SOURCE
         and replay["tags"] == "with_utls,with_gvisor,with_quic,with_wireguard,with_awg"
         and replay["log"] == sha(execution), "replay provenance")
    expected = {("github.com/Ktoto59/obhod-source/obhod-core/internal/" + pkg, test + "/" + name): 1
                for pkg, test, name in inputs}
    actions = {"run": Counter(), "pass": Counter()}
    for line in execution.read_bytes().splitlines():
        test = json.loads(line)
        action = test["Action"]
        need(action not in ("fail", "skip"), "replay test failure")
        key = (test["Package"], test.get("Test"))
        if key in expected and action in actions:
            actions[action][key] += 1
    need(actions["run"] == actions["pass"] == expected, "incomplete replay")
    for name, run in fuzz["fuzz"].items():
        log = folder / (name + ".log")
        need(run["executions"] > 0 and run["elapsed"] >= 180 and run["sha256"] == sha(log), name)
        lines = log.read_text(encoding="utf-8").splitlines()
        need(lines[-2] == "PASS" and lines[-1].startswith("ok  "), log)
        last = re.fullmatch(r"fuzz: elapsed: (\d+)m(\d+)s, execs: (\d+) \(\d+/sec\), "
                            r"new interesting: (\d+) \(total: (\d+)\)", lines[-3])
        need(last is not None, (log, "last fuzz tick"))
        minutes, sec, execs, added, total = map(int, last.groups())
        need((60 * minutes + sec, execs, added, total) ==
             (run["elapsed"], run["executions"], counts[name], run["items"]), (log, "fuzz counts"))
        need(log.with_suffix(".exit").read_text().split() == ["0", run["start"], run["end"]], log)
    for profile in ("router", "full"):
        text = (folder / f"reference-{profile}.log").read_text(encoding="utf-8")
        names = Counter(re.findall(r"^--- PASS: (\S+)", text, re.M))
        need("SKIP" not in text and "FAIL" not in text and names == fuzz["reference"][profile] ==
             dict.fromkeys(("TestEmptyNATPacket", "TestIndexedMatchesSing", "TestIndexSelectionBoundaries",
                            "TestPacketMemory", "TestReferenceNFT"), 3), profile)
        modes = re.findall(r"mode=(dual|v4|barrier) restricted=(true|false) matches=(\d+)", text)
        need(Counter(modes) == {(m, r, "19"): 3 for m in ("dual", "v4", "barrier")
                                for r in ("true", "false")}, (profile, "packet coverage"))
        cases = re.findall(r"--- PASS: TestIndexSelectionBoundaries/(n\d+_size\d+) ", text)
        need(Counter(cases) == dict.fromkeys(("n2047_size0", "n2048_size0", "n2049_size0", "n100000_size0",
                                              "n1024_size32767", "n1024_size32768", "n1024_size32769"), 3),
             (profile, "index thresholds"))
    return sum(len(s["retained"]) + len(s["added"]) for s in suites.values())


def check_shell_tests(client_files):
    for kind in ("source", "asar"):
        path = REPORTS / "ui" / (kind + ".json")
        checks = read(path)
        need(path.with_suffix(".exit").read_text().strip() == "0" and
             names_digest(checks) == "01611199d58235fdeb0a66022ae82f558ac21a68f89dbbf4bb2cd7242c2d6e3d" and
             all(x is True for x in checks.values()), path)
    loaders = {
        "24.10.4": ("8dbd572c30739c500257446216e8dfe4ff53c95dcb5c3fce96983386df1106a6",
                    "6db68cf52d967f88a2ecb48af21b7d575c5c6c573e92f7c9b95785e1acbd7880"),
        "25.12.6": ("c2df9f2291cdc6f4c74f8ec819545fbf44957053033f3362e80eff3794a96e1b",
                    "496599c9c56d3f2fd4f5701398bd2190a7d61576df1f0a17c7adccd20a20768c"),
    }
    client = sha(PACKAGES / "clients" / ("obhod-clients-" + VERSION + "-source.tar.gz"))
    for v, digests in loaders.items():
        path = REPORTS / "ui" / f"luci-{v}.json"
        dom = read(path)
        need(dom["status"] == "PASS" and dom["version"] == v and dom["client"] == client and
             (dom["loader"], dom["theme"]) == digests and dom["test"] == client_files["scripts/check-openwrt-ui.js"],
             path)
        checks = dom["checks"]
        timings = checks.pop("domainTimings")
        need(names_digest(checks) == "c68fab6287be7c7a980071b1736140e424643dda1773264fc1b0a4ec8cc4d65b" and
             all(x is True for x in checks.values()) and
             [r["count"] for r in timings] == [0, 1, 25, 26, 100, 1000, 5000, 10000], path)
    folder = REPORTS / "openwrt-system"
    # Stock APK/IPK fixtures and the legacy core stay distinct from the
    # experimental guest runs. The tester and runtime come from this archive.
    need((folder / "archive").read_text().strip() == CLIENT_SOURCE and
         sha(folder / "sources") == "27164c10566535cec435cd1d97dda4feac3887d5120f2ff9a697ffeef6544b58" and
         sha(folder / "check.previous") == "4af16dc98ea1b71205db4c87b93a8cde0c17954a133a51c31444e435ee6b4660",
         "system test inputs")
    for name, digest in sums(folder / "sources").items():
        if not name.startswith(".tmp/"):
            need(client_files[name] == digest, name)
    need((folder / "exit").read_text().strip() == "0" and
         sha(folder / "log") == "adfb98d73f2980714bc08aced1849a4f245ec89e02433db79c5f280d3c72f122",
         "system test coverage")
    shell = "openwrt/obhod/files/usr/libexec/"
    workers = {shell + "obhod/" + name for name in (
        "control", "dns", "run", "run-native", "monitor", "operation.uc", "inspect.uc")}
    def cases(folder, count, expected, label, header=None):
        log = (folder / "log").read_text(encoding="utf-8")
        successful = re.findall(r"^(test_\w+ \(__main__\.\w+\)) \.\.\. ok$", log, re.M)
        need((folder / "exit").read_text().strip() == "0" and log.rstrip().endswith("\nOK") and
             (header is None or log.startswith(header + "\n")) and
             len(successful) == count and len(re.findall(r"^test_", log, re.M)) == count and
             f"Ran {count} tests in " in log and names_digest(successful) == expected, label)

    folder = REPORTS / "restart"
    files = workers | {"scripts/test-openwrt-restart.py"}
    need(sums(folder / "sources") == {n: client_files[n] for n in files}, "restart sources")
    # The explicit worker list is only a subset. Verify that the archive
    # extracted by this job also checked rpcd, LuCI and every other input.
    unpacked = (folder / "archive-checked.log").read_text(encoding="utf-8").splitlines()
    need(Counter(unpacked) == Counter(n + ": OK" for n in client_files), "restart archive inputs")
    drivers = {n: h for n, h in client_files.items()
               if n.startswith("scripts/test-openwrt") and n.endswith(".py")}
    need(sums(folder / "drivers") == drivers, "restart driver inputs")
    cases(folder, 74, "32c43d45f62c36cef3a77373787812f226e0e25f9dbd6cdfda73d227cfdf4456", "restart coverage")
    fixtures = {
        "apk": {
            ".tmp/openwrt-tools/rootfs.tar.gz": "55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4",
            ".tmp/dns-policy-tools/usr/lib/ucode/socket.so": "cb9e0e21506228ece2cd7afa77b38be8f99bf7258779178c0619e728dac7fa3e",
        },
        "opkg": {
            ".tmp/openwrt-tools/rootfs-24.10.4.tar.gz": "e7f8ab84eef55c7eb23492de7b0517dbc23fbedaa4abbb680fe64720c309dc03",
            ".tmp/openwrt-tools/socket-24.10.so": "930696c4c276f8238c1458caa07552d86d01451620e3c0a203b0de82bdf5558c",
        },
    }
    files = workers | {shell + "rpcd/obhod", "scripts/test-openwrt-audit.py", "scripts/test-openwrt-residual.py"}
    for manager, inputs in fixtures.items():
        folder = REPORTS / "residual" / manager
        need(sums(folder / "sources") == {**inputs, **{n: client_files[n] for n in files}}, "residual sources")
        cases(folder, 44, "e2d49612ede8a9361b179ff84cd8c2d6d6e963f0ec845524e070cf8de8d9be05",
              "residual coverage", "OpenWrt residual fixture " + manager)
    dns_files = {shell + "obhod/" + name for name in (
        "dns-filter-config.uc", "dns-guard.uc", "dns-pool.uc", "job", "control")}
    dns_files.update(("scripts/test-openwrt-audit.py", "scripts/test-openwrt-dns-filter.py"))
    for manager, inputs in fixtures.items():
        folder = REPORTS / "dns-filter" / manager
        tools = {(".tmp/dns-policy-tools/usr/lib/ucode/socket.so" if n.endswith(".so") else n): v
                 for n, v in inputs.items()}
        need(sums(folder / "inputs") == {**tools, **{n: client_files[n] for n in dns_files}},
             "DNS filter sources")
        log = (folder / "log").read_text(encoding="utf-8")
        rows = re.findall(r"^(test_\w+ \(dns_filter_test\.DNSFilterTests\)) \.\.\. ok$", log, re.M)
        need(len(rows) == len(re.findall(r"^test_", log, re.M)) == 8 and
             "Ran 8 tests in " in log and log.rstrip().endswith("\nOK") and
             names_digest(rows) == "de9d9ebd744d5591c63016562ca6c1575ce09320313a079af5f7511a3db1f43c",
             "DNS filter coverage")
    folder = REPORTS / "pipe"
    need((folder / "exits").read_text().splitlines() == ["control 0", "control-race 0"], "pipe runs")
    name = "TestLocalPipePermissionsAndDeadlineCleanup"
    for kind in ("control", "control-race"):
        log = (folder / (kind + ".log")).read_text(encoding="utf-8")
        need(log.splitlines()[-1] == "PASS" and "FAIL" not in log and "DATA RACE" not in log and
             re.findall(r"^--- PASS: (\S+)", log, re.M) == [name] * 25, kind)


USER_EMULATORS = {
    "linux-arm64": ("qemu-aarch64-static", "10675c4a3df1b2ab279a4ff808fac00e158eede951884a3094c796e41e64e685"),
    "linux-mipsle": ("qemu-mipsel-static", "37230b36c79b1f52a016e2bbd4da95044195cceacf693f02738debc7c2a3cfda"),
}


def check_udp(run, path):
    dns1, dns2, stun = ["127.0.0.1", 53], ["127.0.0.2", 53], ["127.0.0.1", 3478]
    need(run["sameSource"] is True and run["events"] == [
        ["A", dns1, False], ["A", dns2, False], ["A", stun, False], ["B", dns1, False],
        ["A", dns1, True], ["B", dns2, False], ["B", dns1, False], ["A", stun, False]
    ], (path, "UDP destinations"))
    need([s["udp"] for s in run["samples"]] == [3, 2, 3, 2, 0], (path, "UDP release"))
    refreshed = run["refreshedAt"]
    need(6 <= refreshed < 7 and [s["old"] for s in run["samples"]] == [3, 2, 2, 1, 0], path)
    for sample, scheduled in zip(run["samples"], (9, 11, refreshed + 9, refreshed + 11)):
        # refreshedAt, before and at are rounded to milliseconds.
        exact = sample["target"]
        need(abs(exact - scheduled) <= .0005 and exact - .0005 <= sample["before"] <=
             sample["at"] <= exact + 1.0005, (path, "UDP timing"))
    need(run["samples"][-1]["udp"] == 0, path)


def check_udp_history():
    """Account for the failed expiry window separately from three later runs."""
    folder = REPORTS / "udp-timing"
    target = "linux-mipsle"
    expected = CORES["standard/" + target]
    tests = [f"{profile}-{kind}" for profile in ("full", "router", "standard", "minimal")
             for kind in ("dns", "udp")]
    products = [
        "8a3289eb3c6cf112d548fddbac280c2bece3f6e8816ab24f6b62556a40694ae8",
        "3f18f1494be36b39f193d59d8aeba8ede36b7c2f226b1971794e8abe44c8c566",
        "2b2afe066a19e1e077d86bfbb072fe11560e04cf91acdb4310ca4d0ea125df03",
    ]
    previous = ""
    for n in range(1, 5):
        base = folder / str(n)
        cases = tests if n <= 2 else ["standard-udp"]
        stamp, environment = (base / "host").read_bytes().split(b"\n", 1)
        fixture = ("d4313c4f6e698bd62123a115e9adba90389078715a3e365f9ad9dec9e5dbc4f8" if n <= 2 else
                   "4b27fedf2b2b47acdc393793f868496ed8166d0f3dabecaa4b94cbe1d075a61d")
        need(hashlib.sha256(environment).hexdigest() == fixture and expected.encode() in environment and
             USER_EMULATORS[target][1].encode() in environment, "UDP timing environment")
        starts = (base / "starts").read_text().splitlines()
        exits = (base / "exits").read_text().splitlines()
        need(len(starts) == len(exits) == len(cases) and previous < stamp.decode(), "UDP timing scope")
        previous = stamp.decode()
        for test, start, end in zip(cases, starts, exits):
            label, first = start.split()
            name, code, last = end.split()
            failure = n == 1 and test == "standard-udp"
            need(label == test == name and int(code) == int(failure) and previous <= first <= last and
                 all(re.fullmatch(r"2027-01-01T\d\d:\d\d:\d\dZ", t) for t in (first, last)), "UDP exit history")
            previous = last
        if n == 1:
            trace = base / "standard-udp.err"
            need(sha(trace) == "d6621d3d48fdc9d7e86c69c791c76397fafbf520a98bd9b64bbbd4ac0ac45270" and
                 "TimeoutError: [Errno missed UDP expiry measurement window]" in trace.read_text(),
                 "UDP missed deadline")
            continue
        path = REPORTS / "compat/linux-mipsle/standard-udp.json" if n == 2 else base / "standard-udp.json"
        run = read(path)
        need(run["result"] == "PASS" and run["binary"] == expected and
             (run["emulator"], run["emulatorSHA256"]) == USER_EMULATORS[target], "UDP repeat identity")
        check_udp(run, path)
        need(sha(path) == products[n - 2], "UDP distinct repetitions")
    return {"first": "FAIL", "cause": "missed UDP expiry measurement window",
            "repeatedMatrix": "PASS", "targeted": ["PASS", "PASS"]}


def check_matched_update(rows):
    """Core-only update on a synthetic ARM64 service with the older clients."""
    folder = REPORTS / "matched"
    report = read(folder / "traffic.json")
    migration = read(folder / "migration.json")
    core = CORES["full/linux-arm64"]
    packages = guest_packages(rows, "arm64", "25.12.6", "full")
    package = "obhod-core-native-0.2.0-r20.apk"
    need(migration["result"] == report["result"] == "PASS" and report["version"] == "25.12.6" and
         migration["cores"] == {"A": CORES_EXP5["full/linux-arm64"], "B": core} and
         migration["packages"]["B"] == {package: packages[package]} and
         set(migration["packages"]["A"]) == {"luci-app-obhod-0.1.21.1-r1.apk", "obhod-0.1.21.1-r1.apk",
                                             "obhod-core-native-0.2.0-r16.apk"} and len(migration["steps"]) == 1,
         "core-only upgrade inputs")
    step = migration["steps"][0]
    before, after = step["before"], step["after"]
    probe = report["verifiedUpdate"]
    need(step["origin"] == "A" and step["target"] == "B" and step["installed"] == core and
         step["enabledAfterInstall"] == 1 and all(before[k] == after[k] for k in
             ("active", "pending", "reason", "settings", "route")) and HEX.fullmatch(before["settings"]) and
         before["protected"] == after["protected"] == 0 and before["pid"] != after["pid"] and
         before["started"] != after["started"] and after["route"] == probe["exit"] == probe["route"] == "A" and
         probe["core"]["managed"] and all(probe["core"][k] == after[k] for k in ("active", "pid", "started")),
         "core-only route and settings")
    need(sha(folder / "migration.json") == "a17c62ec87d16f1277dff5181c847c3f11dba25c2688159622d6b01462b485df" and
         sha(folder / "traffic.json") == "1993ec33996cb13e99c706d3ca9bc2df8831491b959435f5da84f38d5ececf2d",
         "core-only update receipt")
    return {"guest": "arm64", "client": "0.1.21.1", "from": "r16", "to": "r20", "first": "A"}


def check_compat():
    total = 0
    for key, expected in CORES.items():
        profile, target = key.split("/")
        names = ["accept", "protocols", "dns", "udp"]
        if profile != "minimal":
            names += ["tls"]
        if target.startswith("linux-") and profile == "full":
            names += ["wire"]
        if target == "linux-amd64":
            names += ["system"]
            if profile in ("full", "router"):
                names += ["wan", "webrtc"]
            if profile == "full":
                names += ["gvisor", "mixed"]
        for kind in names:
            path = REPORTS / "compat" / target / (profile + "-" + kind + ".json")
            run = read(path)
            if kind in ("tls", "protocols"):
                cases = run["cases"]
                need(run["status"] == "PASS" and run["native"] == expected and
                     names_digest(c["name"] for c in cases) == PROTOCOLS[path.stem], path)
                for case in cases:
                    need(case["status"] == "PASS" and case["sha256"] == STREAM and
                         case["invalidAuth"] in ("denied", "closed"), (path, case["name"]))
            else:
                need(run["result"] == "PASS" and run["binary"] == expected, path)
            if kind in ("dns", "udp"):
                need((run.get("emulator"), run.get("emulatorSHA256")) ==
                     USER_EMULATORS.get(target, (None, None)), (path, "DNS emulator"))
            if kind in ("accept", "mixed", "system", "gvisor", "wan"):
                need(run["sha256"] == STREAM, path)
            if kind == "accept":
                revoked = run["revocation"]
                need(run["length"] == 2097152 and revoked["result"] == "PASS"
                     and revoked["survivingBFlows"] == 2 and run["blockedReceiverHits"] ==
                     revoked["blockedReceiverHits"] == 0, path)
            elif kind == "dns":
                need(run["tcpClosed"] == 12 and run["recoveredCursor"] == 3
                     and run["first"] == "198.18.0.1" and run["unprotectedLoopbackPackets"] == 0, path)
                need(run["observed"] == [["A", "first.test"], ["A", "delayed"],
                                         ["B", "first.test"], ["B", "first.test"]], (path, "FakeIP routes"))
            elif kind == "udp":
                check_udp(run, path)
            elif kind == "wire":
                need([row["name"] for row in run["cases"]] == ["wireguard", "awg"], path)
                for row in run["cases"]:
                    need(row["result"] == "PASS" and row["oldFlows"] >= 3 and row["sha256"] == STREAM, path)
            elif kind == "wan":
                wan = run["wan"]
                need(wan == {"control": 4, "other": 1, "dns4": 0, "dns6": 0}
                     and run["foreignRulePreserved"] and run["rejectedForeignRecovery"], path)
            elif kind == "webrtc":
                need(run["wanControl"] == 1 and [row["exits"] for row in run["rows"]] ==
                     [["A"], ["B"], [], ["B"]] and all(row["wan"] == 0 for row in run["rows"]), path)
            total += 1
    need(total == 89, "compatibility suite")
    return total


def no_retired(counters):
    return counters["oldGenerations"] == counters["heldOutbounds"] == 0 and counters["probeTimers"] == 1


def check_sessions():
    folder = REPORTS / "sessions"
    names = ["vless-tls", "vless-grpc-tls", "anytls", "hysteria2", "tuic-cubic-native", "tuic-cubic-quic-early"]
    # TCP and UDP replies after both revocations are independently accounted
    # for, including old streams via B and streams via its replacement C.
    events = ("A-tcp A-udp " + "A-tcp A-tcp A-udp " * 4 +
              "B-tcp B-udp A-tcp A-udp C-tcp C-udp B-tcp B-udp A-tcp A-udp "
              "C-udp B-tcp B-udp C-tcp C-udp A-tcp A-udp A-tcp A-udp A-udp A-udp A-udp").split()
    for system in ("linux", "windows"):
        for profile in ("full", "router"):
            path = folder / f"{system}-{profile}.json"
            data = read(path)
            peer = read(REPORTS / "compat" / (system + "-amd64") / (profile + "-protocols.json"))
            need(data["result"] == "PASS" and data["binary"] == CORES[f"{profile}/{system}-amd64"]
                 and data["peer"] == peer["serverSha256"], path)
            need([c["name"] for c in data["cases"]] == names, path)
            for case in data["cases"]:
                need(case["result"] == "PASS" and case["exit"] == 0 and case["revokedTCP"] == 3 and
                     case["events"] == events and case["drained"]["oldGenerations"] ==
                     case["drained"]["heldOutbounds"] == 0, (path, case["name"]))
                updates = case["updates"]
                need(len(updates) == 10, path)
                for i, state in enumerate(updates, 1):
                    need(state["id"] == f"r{4 if i == 5 else i}" and state["generation"] == i + (i < 5) and
                         state["selected"] == "AAAAABBBAA"[i - 1] and
                         state["action"] == ("noop" if i == 5 else "applied"), (path, i))
                counts = case["observations"]
                need(counts["newA"]["A"] > counts["revokedA"]["A"] > 0, path)
                if case["name"] in names[3:]:
                    need(counts["initial"]["A"] == counts["unchanged"]["A"] == 1, path)
                else:
                    need(case["closed"] == counts["revokedB"], path)
                for label, phase, code in case["observerResets"]:
                    need(system == "windows" and code == 10054 and
                         ((label == "A" and phase in ("revoke-A", "stop")) or
                          (label in ("B", "C") and phase == "revoke-B")), path)
    for arch in ("amd64", "arm64", "mipsle"):
        wire = read(folder / f"wire-{arch}.json")
        original = read(REPORTS / f"compat/linux-{arch}/full-wire.json")
        need(wire["result"] == "PASS" and wire["binary"] == CORES[f"full/linux-{arch}"] and
             wire["reference"] == original["reference"] and bool(wire["emulator"]) == (arch != "amd64")
             and [c["name"] for c in wire["cases"]] == ["wireguard", "awg"], ("device reapply", arch))
        for test in wire["cases"]:
            need(test["result"] == "PASS" and test["samePeer"] == "restart_required" and
                 test["rotatedPeer"] == "applied" and test["sha256"] == STREAM and
                 test["generation"] == 6 and test["ruleChanges"] == test["noop"] == 4 and
                 test["oldFlows"] >= 3 and len(test["events"]) == 23, test["name"])


def check_revision_races(folder, system):
    for profile in ("full", "router", "standard", "minimal"):
        path = folder / f"revision-{profile}.jsonl"
        trials = [decode(line) for line in path.read_bytes().splitlines()]
        need([t["order"] for t in trials] == ["watch", "manual", "mixed", "race", "race", "race"], path)
        seen = set()
        for n, t in enumerate(trials, 1):
            need(t["result"] == "PASS" and t["trial"] == n and t["platform"].lower().startswith(system+"-")
                 and t["harness"] == "d2d7236b945d46d6acf3bb41dcd7e06d175a3afe4b145f38045706b011368eee"
                 and t["binary"] == CORES[f"{profile}/{system}-amd64"], path)
            winner, contenders = t["winner"], t["contenders"]
            need(set(contenders) == {"mixed", "manual", "watch"} and winner in contenders and
                 t["order"] in (winner, "race") and t["rejections"] == 3 and
                 t["refreshError"] == "conflict" and t["refreshOperation"] in (3, 4), path)
            if t["order"] != "race":
                need(all(v["begin"] >= contenders[winner]["end"] for k, v in contenders.items() if k != winner), path)
            need(all(0 < v["begin"] < v["end"] for v in contenders.values()) and
                 re.fullmatch("[a-f0-9]{64}", contenders["watch"]["manifest"]), path)
            manual = contenders["manual"]
            need(manual["saved"] == winner and (manual["code"], manual["result"], manual["error"]) ==
                 ((0, "applied", None) if winner == "manual" else (3, "error", "conflict")), path)
            mixed = winner == "mixed"
            lost = t["lost"]
            need((lost["command"], lost["base"], lost["revision"]) ==
                 (("discard", "seed", "mixed") if mixed else ("rollback", winner, "undo")), path)
            need(all(0 < count < 8*1024*1024 for count in
                     (lost["droppedBytes"], contenders["mixed"]["droppedBytes"], t["finalDroppedBytes"])), path)
            active, undo, gen, restored = ("seed", "seed", 1, 1) if mixed else (winner, "undo", 2, 3)
            # A new process has its own generation counter and restores the committed revision.
            expected = [(None, "seed", "seed", 1, "running"), (4, active, winner, gen, "error"),
                        (5, active, winner, gen, "restart_required" if mixed else "noop"),
                        (6, undo, undo, restored, "discarded" if mixed else "applied"),
                        (7, undo, undo, restored, "noop"), (8, "watched", "watched", restored+1, "applied"),
                        (1, "committed", "committed", 1, "noop")]
            rows = t["states"]
            need([(r["operation"], r["active"], r["saved"], r["generation"], r["result"]) for r in rows]
                 == expected and all(r["pending"] == (r["saved"] if r["active"] != r["saved"] else None)
                                     for r in rows), path)
            processes = [(r["pid"], r["started"]) for r in rows]
            need(all(pid > 0 and at for pid, at in processes) and len(set(processes[:-1])) == 1 and
                 processes[-1] != processes[0] and not seen.intersection(processes) and
                 t["killed"] == (1 if system == "windows" else -9), path)
            seen.update(processes)
            need(t["firstExits"] == ["A" if mixed else "B", "A", "B", "A"] and
                 t["receivers"] == ["A"]+t["firstExits"], path)
            for field in ("applyReplay", "undoReplay", "restartReplay"):
                before, after = t[field]
                need(before == after and len(before) == 4 and all(type(x) is int and x > 0 for x in before[:3])
                     and re.fullmatch("[a-f0-9]{64}", before[3]), path)
            need(len({t[field][0][3] for field in ("applyReplay", "undoReplay", "restartReplay")}) == 3, path)


def check_staging_retry(folder):
    path = folder / "staging-retry.jsonl"
    trials = [decode(line) for line in path.read_bytes().splitlines()]
    order = [(CORES[f"{profile}/windows-amd64"], n)
             for profile in ("full", "router") for n in range(1, 4)]
    need([(t["sha"], t["run"]) for t in trials] == order, path)
    for trial in trials:
        need(trial["result"] == "PASS" and trial["keptDownload"] is True and
             trial["denied"] == dict(code=2, active="a", result="error", error="commit_failed") and
             trial["afterUnlock"] == dict(code=0, active="b", result="applied", error=None) and
             trial["receivers"] == ["A", "A", "B", "B"] and trial["restored"] == "b" and
             len(trial["beforeRetry"]) == 1 and trial["beforeRetry"][0] > 0 and
             trial["afterRetry"] == trial["residueAfterRestart"] == [], path)


def check_writer_handoff(folder, commit):
    path = folder / "handoff.json"
    trial = read(path)
    need(trial["result"] == "PASS" and trial["binary"] == CORES["full/windows-amd64"] and
         trial["synced"] == commit["overlay"] ==
         WRITER_SYNC and
         trial["closing"] == WRITER_CLOSING, path)
    order = [(kill, n) for kill in (False, True) for n in range(1, 7)]
    need(len(trial["cases"]) == len(order), path)
    empty = dict(files=0, bytes=0, tickets=0)
    written = dict(files=1, bytes=53766, tickets=1)
    for case, (kill, n) in zip(trial["cases"], order):
        need(case["killFirst"] is kill and case["n"] == n and
             case["firstPid"] > 0 and case["secondPid"] > 0 and case["firstPid"] != case["secondPid"] and
             case["receipt"] == "stopping" and case["active"] == "a" and
             (case["firstExit"], case["secondExit"]) == (0, 1) and
             case["released"] == case["closed"] == empty and case["synced"] == case["killed"] == written and
             case["recovered"] == dict(empty, tickets=1), (path, kill, n))


def check_cutover_receipts(path, trial):
    flows = {port: [] for port in range(17001, 17006)}
    direct = 0
    for name, network, (host, port), when in trial["receipts"]:
        need(host == "127.0.0.1" and when > 0, path)
        if name == "direct":
            need(network == "TCP" and port not in flows, path)
            direct += 1
            continue
        need(port in flows and network == ("UDP" if port == 17005 else "TCP"), path)
        flows[port].append((name, when))
    changes = list("BA" * 50)
    udp = ["A"] + [label for new in changes for label in (new, "A")]
    need(direct == 1, path)
    for port, labels in ((17001, ["A"] * 4), (17002, changes), (17003, ["A"] * 10), (17005, udp)):
        need([name for name, _ in flows[port]] == labels, (path, "receiver", port))
    decisions = trial["decisions"]
    need(len(decisions) == 100, path)
    for i, (decision, (_, when)) in enumerate(zip(decisions, flows[17002]), 1):
        need(decision["i"] == i and decision["revision"] == f"r{i}" and decision["exit"] == changes[i-1]
             and decision["old"] >= 5 and decision["begin"] <= decision["ack"] <= when <= decision["ready"]
             and len(decision["prior"]) == int(i % 10 == 1), (path, i))
        if i > 1:
            need(decisions[i-2]["ready"] <= decision["begin"], (path, i))
        for begin, end, status in decision["prior"]:
            need(status == "ok" and begin < decision["begin"] < decision["ack"] < end, (path, i))
    need(len(trial["background"]) == len(flows[17004]) > 0, path)
    crossing = 0
    for (start, end, result), (name, received) in zip(trial["background"], flows[17004]):
        first = sum(d["ack"] <= start for d in decisions)
        last = sum(d["begin"] <= received for d in decisions)
        need(result == "ok" and start <= received <= end and
             name in {"AB"[i % 2] for i in range(first, last + 1)}, (path, "background"))
        crossing += first != last
    need(crossing == trial["overlapping"] > 0, path)


def check_migration(path, key):
    data = read(path)
    system = key.split("/")[1].split("-")[0]
    need(data["result"] == "PASS" and data["A"]["sha256"] == REFERENCE[key] and
         data["B"]["sha256"] == CORES[key] and data["B"]["version"]["build"] == BUILD and
         data["source"] == dict(count=16000, bytes=352043,
                                sha256="18bde0eb6224b3076b53424e05b677bfa9214a436e4b099cd79f8416fdcf783f"),
         (path, "migration inputs"))
    for edition, name in (("A", "0.1.2-experimental"), ("B", VERSION)):
        v = data[edition]["version"]
        need(v["version"] == name and v["os"] == system and v["arch"] == "amd64" and
             v["schema"] == v["ipc"] == 1, (path, edition))

    # Each row pins both the selected listener and an independent receiver.
    # The process changes only on an actual restart or binary replacement.
    steps = data["steps"]
    fields = ("label", "version", "active", "pending", "listener", "exit")
    need([tuple(s[k] for k in fields) for s in steps] == [
        ("fresh", "A", "old-1", "", 0, "A"),
        ("stage-old", "A", "old-2", "old-3", 0, "B"),
        ("upgrade-offline", "B", "old-2", "old-3", 0, "B"),
        ("confirm-old-on-new", "B", "old-3", "", 1, "A"),
        ("write-new", "B", "new-1", "", 1, "B"),
        ("stage-new", "B", "new-1", "new-2", 1, "B"),
        ("downgrade-offline", "A", "new-1", "new-2", 1, "B"),
        ("confirm-new-on-old", "A", "new-2", "", 2, "A"),
        ("upgrade-again", "B", "new-2", "", 2, "A"),
    ], (path, "migration states"))
    processes = [(s["pid"], s["started"]) for s in steps]
    boots = [processes[i] for i in (0, 2, 3, 6, 7, 8)]
    need(len(set(boots)) == 6 and processes == [boots[i] for i in (0, 0, 1, 2, 2, 2, 3, 4, 5)],
         (path, "migration processes"))
    for i, step in enumerate(steps):
        need(step["received"] == [step["exit"], "direct"] and step["control"] == "direct"
             and step["blocked"] == 0, (path, "migration traffic", i))
        need(HEX.fullmatch(step["journal"]) and step["journalBytes"] > 0, (path, "journal", i))
        if i in (2, 6, 8):
            need(all(step[k] == steps[i-1][k] for k in ("journal", "journalBytes")),
                 (path, "offline journal", i))
    need(len(data["exits"]) == len(boots), (path, "migration stops"))
    for i, (record, (pid, _)) in enumerate(zip(data["exits"], boots)):
        killed = i == 2
        need(record["pid"] == pid and record["intentionalKill"] is killed and
             record["returncode"] == ((1 if system == "windows" else -9) if killed else 0),
             (path, "migration stops", i))


def check_changes():
    stages = ["prepare", "created", "written", "synced", "renamed", "published", "receipt", "acked",
              "recoverPending", "synced", "renamed", "sequence", "reverse", "forward", "assigned", "denied"]
    for system in ("linux", "windows"):
        folder = REPORTS / "behavior" / system
        commit = read(folder / "commit.json")
        staging = read(folder / "staging.json")
        need(commit["result"] == staging["result"] == "PASS" and commit["binary"] == staging["binary"] ==
             CORES[f"full/{system}-amd64"], folder)
        need([c["stage"] for c in commit["cases"]] == stages, "interrupted transactions")
        if system == "windows":
            check_writer_handoff(folder, commit)
            check_staging_retry(folder)
        for case in commit["cases"]:
            need(case["result"] == "PASS", case["stage"])
            if case["stage"] == "denied":
                need(case["mode"] == ("ENOSPC" if system == "linux" else "sharingDenied")
                     and case["code"] == "commit_failed" and case["active"] == "a"
                     and case["sha256"] == STREAM and case["exit"] == 0, case["stage"])
            elif case["mode"] == "fake":
                need(set(case["recovered"]) == {f"198.18.0.{i}" for i in range(1, 4)}
                     and case["normalExit"] == 0, case["stage"])
            else:
                restored = case["recovered"]
                need(restored[0]["active"] == case["expectedActive"]
                     and all(r["receiver"] == r["active"].upper() and r["exit"] == 0
                             and min(r["positive"], r["blocked"]) > 0 for r in restored), case["stage"])
        # The interrupted transaction may still own one file before recovery.
        # Check after every fresh start, then again after the writer has exited.
        empty = {"files": 0, "bytes": 0}
        need(len(staging["cycles"]) == 6 and staging["final"] == empty and
             all(c["killed"]["files"] == 1 and c["started"] == c["stopped"] == empty
                 for c in staging["cycles"]), "staging files")
        check_revision_races(folder, system)
        for profile in ("full", "router"):
            expected = CORES[f"{profile}/{system}-amd64"]
            path = folder / f"cutover-{profile}.json"
            trial = read(path)
            need(trial["result"] == "PASS" and trial["binary"] == expected and trial["exit"] == 0
                 and trial["sha256"] == [STREAM] * 4 and no_retired(trial["drained"]), path)
            check_cutover_receipts(path, trial)
            check_migration(folder / f"migration-{profile}.json", f"{profile}/{system}-amd64")
            path = folder / f"waves-{profile}.json"
            probe = read(path)
            need(probe["result"] == "PASS" and probe["sha256"] == expected and not probe["pilot"]
                 and probe["exit"] == 0 and probe["intervalSec"] == 300 and len(probe["waves"]) == 3
                 and len(probe["arrivals"]) == probe["responses"] == 150, path)
            need([r["generation"] for r in probe["applies"]] == list(range(2, 22))
                 and all(r["inFlight"] > 0 for r in probe["applies"]), path)
            labels = {f"n{i}" for i in range(50)}
            for n, wave in enumerate(probe["waves"]):
                batch = probe["arrivals"][50*n:50*(n+1)]
                need({name for _, name in batch} == set(wave["delays"]) == labels and
                     min(wave["delays"].values()) >= 0 and wave["wave"] == n + 1 and
                     wave["metrics"]["probeTimers"] == 1 and
                     (not n or 298.5 < wave["afterPriorStatus"] < 302), (path, "wave", n))
            if system == "linux":
                path = folder / f"pressure-{profile}.json"
                test = read(path)
                need(test["result"] == "PASS" and test["binary"] == expected and test["limit"] == 96 << 20
                     and len(test["lists"]) == 9 and all(HEX.fullmatch(x) for x in test["lists"])
                     and test["names"] == 100000 and test["nodes"] == 21, path)
                need(test["downloads"] == [STREAM] * 4 and test["canary"] == test["refused"] == "resource_limit"
                     and test["withoutFiller"] == "applied" and test["exit"] == 0 and no_retired(test["idle"]["go"]), path)
                for phase, revision, old in (("held", "r3", 3), ("afterFailure", "r3", 3),
                                             ("afterRetry", "r4", 4), ("idle", "r4", 0)):
                    point = test[phase]
                    need(point["revision"] == revision and point["old"] == point["go"]["oldGenerations"] == old,
                         (path, phase))
                for marker in ("oom", "oom_kill"):
                    need(test["before"][marker] == test["final"][marker], (path, marker))


def guest_packages(rows, arch, version, profile):
    package_arch = {"amd64": "x86_64", "arm64": "aarch64_generic", "mipsle": "mipsel_24kc"}[arch]
    return {Path(row["filename"]).name: row["packageSHA256"] for row in rows
            if version.startswith(row["release"] + ".") and
            (row["profile"] == "client" or row["profile"] == profile and row["arch"] == package_arch)}


GUEST_KERNELS = {
    ("amd64", "24.10.4"): "06199141695a347a586964d89bffea5b2da3e75728e91fe826ed55e4b6aecc3c",
    ("amd64", "25.12.6"): "8f70595f3a6eec3112e007450a1a600153904deffa52ab368712342583cb387c",
    ("arm64", "24.10.4"): "5175c026ad2fb75ef7db7e6b61889e9304ad444081bb972831f451cc58f974b2",
    ("arm64", "25.12.6"): "2b9ce48df5536e993ee691339057828488e4a31be9c2bb5d3f6120f1135fcbb0",
    ("mipsle", "24.10.4"): "c73022e3bfc9a3af51df9974469f0c3954c9e71335e469aa23d86b9b6c49b52e",
    ("mipsle", "25.12.6"): "865d6e9054635ccd92c56c736f5d4fcd837988411f490060752f8cb0d106105c",
}


def check_boot(vm, arch, version, count, path):
    need(vm["kernelSHA"] == GUEST_KERNELS[arch, version] and
         vm["boots"] == [f"vm-{arch}-{version}-{i+1}.log" for i in range(count)],
         (path, "guest kernel or boots"))
    need([c["boot"] for c in vm["clocks"]] == vm["boots"], (path, "clock records"))
    for row in vm["clocks"]:
        a, b = row["begin"], row["end"]
        need(row["accelerator"] == ("kvm" if arch == "amd64" else "tcg"),
             (path, "guest accelerator"))
        need(0 < a["rawBeforeUs"] <= a["rawAfterUs"] < b["rawBeforeUs"] <= b["rawAfterUs"],
             (path, "raw clock brackets"))
        lo, hi = ("rawBeforeUs", "rawAfterUs") if arch == "amd64" else ("beforeUs", "afterUs")
        elapsed = b["guestUs"] - a["guestUs"]
        need(0 < a["beforeUs"] <= a["afterUs"] < b["beforeUs"] <= b["afterUs"] and
             0 < a["guestUs"] < b["guestUs"] and 0 < a["utcUs"] < b["utcUs"] and
             .95 * (b[hi] - a[lo]) <= elapsed <= 1.05 * (b[lo] - a[hi]),
             (path, "guest clock"))
        if arch != "amd64":
            need([s["stage"] for s in row["startup"]] == ["setup", "ready"], path)
            first, last = row["startup"]
            host = last["hostUs"] - first["hostUs"]
            guest = round(1e6 * (last["guestSec"] - first["guestSec"]))
            need(0 < .95 * host <= guest <= 1.05 * host and last["hostUs"] <= a["beforeUs"],
                 (path, "startup clock"))


def check_stops(stops, source):
    need([s["order"] for s in stops] == ["crashStop", "stopImmediate", "stopRespawn"], source)
    for stop in stops:
        need(stop["durationMs"] > 0 and stop["code"] == 0 and stop["timeline"] and
             all(stop[k] is True for k in ("valid", "ok", "stopped", "restoredDNS",
                                            "disabledRecover", "ownership")), (source, stop["order"]))
        # A respawn already running before the call is a distinct case.
        # After we have observed the TUN disappear it must stay down.
        # Only the first row is a complete snapshot. Later rows are deltas.
        key = "/sys/class/net/obhod-tun/ifindex"
        fields = {"ready", "run-pid", "native.sock", "network-obhod-tun.json", "fw4-native.nft",
                  "dns-watch", key, "/etc/obhod/dns-backup.json", "/etc/config/dhcp", "/etc/config/obhod",
                  "/var/lock/obhod-apply.lock", "/var/lock/obhod-job.lock", "atMs"}
        need(set(stop["timeline"][0]) == fields, (source, "initial stop snapshot"))
        stamp = stop["killToCallMs"]
        need(type(stamp) is int and stamp >= 0 and stop["pid"] > 0, source)
        fields.add("atReturn")
        down = False
        for record in stop["timeline"]:
            need(len(record) > 1 and record.keys() <= fields and type(record.get("atMs")) is int and
                 record["atMs"] >= stamp, (source, "inconsistent stop timeline"))
            stamp = record["atMs"]
            if key in record:
                value = record[key]
                need(isinstance(value, bool) or (isinstance(value, str) and value.isdecimal() and int(value) > 0),
                     (source, "invalid TUN observation"))
                need(not down or value is False, (source, "TUN reappeared during stop"))
                down = value is False
        need(down, (source, "missing TUN teardown"))
        last = stop["timeline"][-1]
        need(set(last) == {"atMs", "atReturn", key} and last["atReturn"] is True and
             last[key] is False and all("atReturn" not in item for item in stop["timeline"][:-1]) and
             last["atMs"] >= stop["killToCallMs"] + stop["durationMs"],
             (source, "missing stop completion sample"))


def check_stop_pressure(rows):
    packages = guest_packages(rows, "arm64", "25.12.6", "full")
    for mode in ("base", "busy"):
        path = REPORTS / "stops" / (mode + ".json")
        report = read(path)
        need(report["result"] == "PASS" and report["stopOnly"] is True and report["arch"] == "arm64" and
             report["version"] == "25.12.6" and report["ramMiB"] == 192 and
             report["packages"] == packages and report["coreSHA"] == CORES["full/linux-arm64"], path)
        check_boot(report, "arm64", "25.12.6", 1, path)
        check_stops(report["stops"], path)
        for stop in report["stops"]:
            cpu = stop.get("pressureCPUUs")
            need(type(cpu) is int and (cpu > 0 if mode == "busy" else cpu == 0) and
                 stop.get("stopPressure") == ("one" if mode == "busy" else ""),
                 (path, "stop load measurement"))


def check_windows_stops():
    for profile in ("full", "router"):
        path = REPORTS / "stops" / f"windows-{profile}.jsonl"
        header, *rows = map(decode, path.read_text(encoding="utf-8-sig").splitlines())
        need(header["sha256"] == CORES[profile + "/windows-amd64"] and
             header["trials"] == len(rows) == 500, path)
        for i, r in enumerate(rows):
            need(r["ok"] and r["trial"] == i and r["pid"] > 0 and r["cli"] == r["child"] == 0 and
                 r["result"] == "stopping" and r["code"] is None and 0 <= r["ack_ms"] <= r["exit_ms"],
                 (path, i))


def check_filters(firewall, arch, source, require_bracket=False):
    outage = firewall["outage"]
    need("error" in outage["refused"] and outage["restored"]["exit"] == "B", source)
    windows = firewall["windows"]
    need([row["operation"] for row in windows] == ["restart", "reload"], source)
    for phase in [outage] + windows:
        need(phase["before"]["protected"] == phase["after"]["protected"] == 0 and
             phase["after"]["control"] > phase["before"]["control"], source)
    interval, capacity = (10, 12) if arch == "amd64" else (100, 4)
    for window, delay in zip(windows, ("restartMs", "reloadWithWriterMs")):
        count = window["samples"]
        need(window["recoveryMs"] == firewall[delay] >= 0 and window["durationMs"] > 0 and
             window["requestedIntervalMs"] == interval and window["maxConcurrent"] == capacity and
             type(window["skipped"]) is int and window["skipped"] >= 0, (source, "firewall sample window"))
        need(window["result"] == "PASS" and window["firstRead"] and window["runtimeHooks"]
             and count == len(window["points"]) > 0 and window["firstAfter"]["exit"] == "B"
             and window["receivers"] == ["B"] * count, source)
        after = window["firstAfter"]
        # The sampler is joined before the first post-operation connection.
        # Each timestamp and duration is rounded separately to 0.001 ms.
        need(all(p.get("exit") == "B" and "error" not in p and p["ms"] >= 0 and p["durationMs"] >= 0
                 for p in window["points"] + [after]) and
             min(p["ms"] for p in window["points"]) < window["durationMs"] <= after["ms"] and
             all(p["ms"] + p["durationMs"] <= after["ms"] + .002 for p in window["points"]),
             (source, "firewall traffic"))
        # New receipts bracket the call on the sampler clock. Joining a late
        # request can take longer than the actual RPC. A complete round trip
        # still has to fit strictly inside the call, including rounding error.
        if require_bracket or "rpcBeginMs" in window or "rpcEndMs" in window:
            latest_start, earliest_end = window.get("rpcBeginMs"), window.get("rpcEndMs")
            need(all(type(t) in (int, float) for t in (latest_start, earliest_end)) and
                 0 <= latest_start < earliest_end <= after["ms"] and
                 abs(earliest_end - latest_start - window["durationMs"]) <= .002,
                 (source, "firewall RPC bracket"))
        else:
            # Earlier records lack both marks. Use only the guaranteed
            # overlap for every possible RPC start in [0, T-D].
            earliest_end = window["durationMs"]
            latest_start = after["ms"] - earliest_end
        need(any(latest_start + .002 < p["ms"] and p["ms"] + p["durationMs"] < earliest_end - .002
                 for p in window["points"]), (source, "firewall overlap", window["operation"]))


def check_upgrade(path, expected_core, packages, version, profile):
    trial = read(path)
    reference = REPORTS / "upgrade/reference.json"
    need(sha(reference) == "71085df293c2dcc5df5ccbd2547d16ab846ee4bee492403820055339ae11d323" and
         trial["packages"]["A"] == guest_packages(read(reference), "amd64", version, profile) and
         trial["cores"]["A"] == REFERENCE[f"{profile}/linux-amd64"], path)
    need(trial["result"] == "PASS" and trial["packages"]["B"] == packages and
         trial["cores"]["B"] == expected_core != trial["cores"]["A"], path)
    need([(s["origin"], s["target"]) for s in trial["steps"]] ==
         [("A", "B"), ("B", "A"), ("A", "B")], path)
    for i, step in enumerate(trial["steps"]):
        before, after = step["before"], step["after"]
        need(step["installed"] == trial["cores"][step["target"]], path)
        need(type(step["enabledAfterInstall"]) is int and
             step["enabledAfterInstall"] == (0 if version.startswith("24.") else 1), path)
        need(all(type(r["pid"]) is int and r["pid"] > 0 and isinstance(r["settings"], str)
                 and HEX.fullmatch(r["settings"]) for r in (before, after)), (path, "upgrade receipt"))
        need(before["pid"] != after["pid"] and before["started"] != after["started"] and
             before["reason"] == (["tun.strictDns"] if i else None), path)
        need(all(before[k] == after[k] for k in ("active", "pending", "reason", "settings", "route"))
             and before["protected"] == after["protected"] == 0 and bool(after["pending"]) == bool(i)
             and after["route"] == ("B" if i else "A"), path)
    # The next operation after downgrading a pending profile is the upgrade
    # of the very same running service. No apply or reboot separates them.
    first, down, up = trial["steps"]
    need(down["after"] == up["before"] and
         first["after"]["settings"] != down["before"]["settings"],
         (path, "pending upgrade continuity"))
    need([s["target"] for s in trial["offline"]] == ["B", "A"], (path, "disabled migration"))
    settings = trial["steps"][0]["before"]["settings"]
    for step in trial["offline"]:
        need(step["enabled"] is False and step["running"] is False and step["settings"] == settings
             and step["installed"] == trial["cores"][step["target"]], (path, "disabled migration"))
    return trial


def check_lan_recovery(data, ui, path, *, active_dns=False):
    """Check restoration of pre-service DNS, independently of the service resolver."""
    net = data["dnsTraffic"]
    rows, seen = net["rows"], net["seen"]
    revisions = ("h37-active-dns-1", "h37-marked-1", "h39-dns-c16-2" if EXP6 else "h39-dns-c15-2") if active_dns else ("h24-lan-v1",)
    need(data["revision"] in revisions and data["fixture"] == "ac6667d" and
         not any(net[k] for k in ("invalid", "unexpected", "errors", "protected", "exceptions")),
         (path, "LAN DNS observation"))
    need(len(rows) > 12 and [r["index"] for r in rows] == list(range(1, len(rows) + 1)) and
         all(r["start"] <= r["end"] and r["utc"] <= r["closed"] for r in rows) and
         all(a["end"] <= b["start"] for a, b in zip(rows, rows[1:])), (path, "LAN DNS clock"))
    received = {x["index"]: x["raw"] for x in seen}
    need(all(1 <= i <= len(rows) and rows[i - 1]["start"] <= t for i, t in received.items()), path)
    for r in rows:
        if r["status"] == "ok":
            need(r["start"] <= received.get(r["index"], -1) <= r["end"], (path, "LAN DNS receiver"))
        else:
            need(r["phase"] == "during", (path, "LAN DNS control"))
    trials = data["trials"]
    need(ui["result"] == "DIAG_COMPLETE" and ui["first"]["exit"] == "A" and
         ui["check"]["outcomes"] == [t["startup"] for t in trials] and
         ui["check"]["cleanup"] == ["PASS"] * 3, (path, "fallback traffic"))
    prior = total = 0
    measurements = []
    for i, trial in enumerate(trials, 1):
        need(prior < trial["entered"] < trial["leaving"] <= trial["left"] and
             trial["initialEvidence"] and trial["finalEvidence"], (path, "trial window"))
        prior = trial["left"]
        probes = [r for r in rows if trial["entered"] <= r["start"] <= r["end"] <= trial["leaving"]]
        total += len(probes)
        need(len(probes) > 3 and probes[0]["phase"] == f"pre-{i}" and
             probes[-1]["phase"] == f"post-{i}" and
             all(r["phase"] == "during" for r in probes[1:-1]), (path, "LAN probe group"))
        if i == 2 and not active_dns:
            quota = trial["quota"]
            need(trial["heldMax"] == quota["cpuMax"] == "40000 100000" and quota["released"], path)
            before, after = (dict(l.split() for l in quota[k].splitlines()) for k in ("start", "end"))
            need(int(after["nr_throttled"]) > int(before["nr_throttled"]), (path, "quota enforcement"))
        verdict = trial.get("stop", trial["start"])["polls"][-1]
        need(not any(verdict[k] for k in ("running", "enabled", "jobBusy", "applyBusy")) and
             trial["origin"] == verdict["monotonicRaw"], (path, "final service state"))
        checks = trial["checks"] + [trial["afterFiveSeconds"]]
        origin = trial["origin"]
        need(origin < checks[0]["monotonicRaw"] and checks[-1]["monotonicRaw"] < probes[-1]["start"]
             and all(x["monotonicRaw"] < y["monotonicRaw"] for x, y in zip(checks, checks[1:])), path)
        for c in checks:
            need(c["ok"] == all(c[k] for k in ("network", "clean", "dns")) and
                 c["network"] == (not c["added"] and not c["removed"]) and not c["forced"],
                 (path, "network delta"))
        need(all(not x["ok"] for x in checks[:-2]) and all(x["ok"] for x in checks[-2:]) and
             not any(v for k, v in checks[-1]["runtime"].items() if k != "uptime"),
             (path, "residual process or listener"))
        post = [r for r in probes if r["start"] >= origin]
        first = next((r for r in post if r["status"] == "ok"), None)
        need(first and all(r["status"] == "ok" for r in post if r["index"] >= first["index"]),
             (path, "DNS recovery"))
        # Active sing-box forwards to a separate DoH fixture. These TXT
        # probes identify the original DNS, not health of the active DoH.
        start_ack = trial["start"]["polls"][-1]["monotonicRaw"]
        stop_start = trial["stop"]["begin"]["rawBeforeUs"] * 1000 if "stop" in trial else origin
        need(trial["entered"] < start_ack <= stop_start <= origin, (path, "start/stop clock"))
        groups = []
        for low, high in zip((trial["entered"], start_ack, stop_start), (start_ack, stop_start, origin)):
            span = [r for r in probes if low <= r["start"] < high]
            groups.append({"probes": len(span), "originalReplies": sum(r["status"] == "ok" for r in span)})
        need(sum(g["probes"] for g in groups) + len(post) == len(probes), (path, "probe count"))
        measurements.append(dict(probes=len(post), failed=sum(r["status"] != "ok" for r in post),
                                 throughStart=groups[0], active=groups[1], throughStop=groups[2],
                                 firstReplySec=round((first["end"]-origin)/1e9, 3),
                                 firstCleanCheckSec=round((checks[-2]["monotonicRaw"]-origin)/1e9, 3)))
    need(total == len(rows), (path, "ungrouped probes"))
    return measurements


def dns_question(name, kind):
    import struct
    return (b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
            + b"\0" + struct.pack("!HH", kind, 1))


def check_dns_rows(h, cycle, path, *, old_txt=False, low=0, high=2**63):
    """Match the exact client name, type and class to the *resolver* timestamp."""
    import ipaddress
    import struct
    suffixes = ["lab.example.org", "lab.example.net", "protected.example.com",
                "from-list.test" if old_txt else "from-list.example.net"]
    plan = [(kind, tcp, suffix) for kind in ([16] if old_txt else [1, 16])
            for tcp in (False, True) for suffix in suffixes]
    need(len(h["rows"]) == len(plan), (path, "DNS case count"))
    found = 0
    for (kind, tcp, suffix), row in zip(plan, h["rows"]):
        part = "" if old_txt else f"-{kind}"
        name = f"h37-{cycle}-{int(tcp)}{part}.{suffix}"
        protected = suffix != "lab.example.net"
        need(row["name"] == name and row["tcp"] is tcp and row["protected"] is protected and
             (old_txt or row["kind"] == kind) and "error" not in row and
             low < row["start"] <= row["end"] < high and row["bad"] == 0, (path, "DNS request"))
        low = row["end"]
        key = dns_question(name, kind)
        wire = bytes.fromhex(row["info"])
        ident, flags, nq, na, _, _ = struct.unpack_from("!6H", wire)
        end = 12 + len(key)
        need(ident == 77 and flags & 0x8000 and not flags & 0x0200 and
             flags & 15 == row["rcode"] == 0 and nq == na == row["answers"] == 1 and
             wire[12:end].lower() == key, (path, "DNS wire question"))
        if wire[end:end + 2] == b"\xc0\x0c":
            end += 2
        else:
            need(wire[end:end+len(key)-4].lower() == key[:-4], (path, "DNS owner"))
            end += len(key) - 4
        rr, cls, ttl, size = struct.unpack_from("!HHIH", wire, end)
        detail = wire[end+10:end+14]
        need((rr, cls, size) == (kind, 1, 4) and len(detail) == 4, (path, "DNS wire answer"))
        if kind == 16:
            need(detail == b"\x03lab" and row["address"] == detail.hex(), (path, "DNS TXT reply"))
        else:
            address = ipaddress.IPv4Address(detail)
            expected = (address in ipaddress.IPv4Network("198.18.0.0/15") if protected
                        else str(address) == "93.184.216.34")
            need(expected and row["address"] == str(address), (path, "DNS A reply"))
        expected = "A" if protected and (not old_txt or suffix == suffixes[0]) else "direct"
        events = [e for e in h["receiverLog"] if e["question"] == key.hex()]
        need(len(events) == 1 and row["seen"] == events and events[0]["via"] == expected and
             row["start"] <= events[0]["at"] <= row["end"], (path, "DNS exact receiver"))
        found += int(protected and expected == "direct")
    return found


def check_active_dns(packages):
    folder = REPORTS / "active-dns"
    core = CORES["full/linux-arm64"]
    legacy_hash = ("5ffa72133974502d84943de34125292f50057272e5d64200a887c53a198fabd0" if EXP6 else
                   "852cb2772e7e0bcf30ccf4f98f4ea870d0e218cf3579b5afbc67f72e662b40a1")
    native_hash = ("981ccae4e33674c92bd00570ee81b79e2969568a6ad050ece2b2cb4f2cb2e5a9" if EXP6 else
                   "a720d89a170e12237f53a13e542f98db62d42eb0aec5ad8fb60d49e5c3de6942")
    totals = {"refusedBefore": 0, "wrongDirectBefore": 0, "native": 0, "singBox": 0}
    for number, tag in enumerate(("refused", "mixed", "candidate")):
        path = folder / (tag + ".json")
        payload = read(path)
        ui = read(folder / (tag + "-ui.json"))
        index = packages
        if number < 2:
            meta = folder / (tag + "-packages.json")
            need(sha(meta) == ("f1fd9c872a053b003e43b2d1459f52d980f8a06984a766d8ce4eb558546457ff",
                               "c117f993d31165a3b0ee232c9b6825f325c3090966b565455c07f80053be00c9")[number],
                 (meta, "earlier DNS client"))
            index = read(meta)
        expected = guest_packages(index, "arm64", "25.12.6", "full")
        need(payload["completed"] and payload["plan"] == [None] * 3 and len(payload["trials"]) == 3 and
             payload["revision"] == ("h37-active-dns-1", "h37-marked-1", "h39-dns-c16-2" if EXP6 else "h39-dns-c15-2")[number] and
             payload["boots"] == ["vm-arm64-25.12.6-1.log"] and
             payload["coreSHA"] == (CORES_EXP5["full/linux-arm64"] if number < 2 else core) and
             payload["packages"] == expected and payload["pre"]["ok"] and payload["directProtected"] == 0,
             (path, "active DNS guest"))
        check_lan_recovery(payload, ui, path, active_dns=True)
        if number == 2:
            native = read(folder / "native.json")
            need(native["coreSHA"] == core and native["packages"] == expected and
                 native["arch"] == "arm64" and native["ram"] == 192, (path, "native DNS guest"))
            check_dns_rows(native["h37"], 0, path)
            totals["native"] = len(native["h37"]["rows"])
        for i, t in enumerate(payload["trials"], 1):
            start = t["start"]["polls"][-1]
            h = t["h37"]
            need(t["startup"] == t["cleanup"] == "PASS" and t["traffic"] is True and
                 start["jobState"] == "done" and start["running"] and start["enabled"] and
                 t["stop"]["polls"][-1]["jobState"] == "done" and
                 "127.0.0.1#1053" in h["activeDns"] and
                 all("table inet obhod_dns_guard" in h[k] and "table inet sing-box" in h[k]
                     for k in ("activeStatus", "endStatus")), (path, "active DNS service"))
            low, high = start["monotonicRaw"], t["stop"]["begin"]["rawBeforeUs"] * 1000
            if number == 0:
                need(len(h["rows"]) == 4, path)
                for j, row in enumerate(h["rows"]):
                    need(row["protected"] is (j % 2 == 0) and row["tcp"] is (j >= 2) and
                         low < row["start"] <= row["end"] < high and row["bad"] == 0 and
                         row["error"] == "ConnectionRefusedError" and "info" not in row and
                         not row["tunneled"] and not row["direct"], (path, "original DNS refusal"))
                    totals["refusedBefore"] += 1
                    low = row["end"]
            else:
                totals["wrongDirectBefore"] += check_dns_rows(h, i, path, old_txt=number == 1, low=low, high=high)
                if number == 2:
                    totals["singBox"] += len(h["rows"])
        need(sha(path) == ("c1f9739275cd15785ebf4e35f963a7df42dbe66ec17d996a810cea171e95f861",
                           "7161017e2ffa72221dd56751d182613d71d17018a310893d15ceac271bcd5732",
                           legacy_hash)[number], (path, "active DNS receipt"))
    need(sha(folder / "native.json") == native_hash and
         totals == {"refusedBefore": 12, "wrongDirectBefore": 12, "native": 16, "singBox": 48},
         "active DNS totals")
    return totals


def check_legacy_timeouts():
    """Incomplete .12 runs are evidence of failed launches, never success receipts."""
    folder = REPORTS / "fallback-pressure"
    index = folder / "c12-packages.json"
    index = index.read_bytes()
    need(hashlib.sha256(index).hexdigest() == "1de86a4a40ab7cf7dc9990582b8f9f240c8c3c3da5a9e6d630cc801a57865324", "timeout package index")
    packages = guest_packages(decode(index), "arm64", "25.12.6", "full")
    # Trial 15 also recorded diagnostic counters inside the disposable guest.
    cases = (
        (13, "a1316b41049b7e833084a7eaa01c0a5b6825ec04e4b64e230a5c4e0e8e3cfdeb", 154, 0),
        (14, "8605060165cf480b50c7a69709c96e2aba5ee8b39b10bd125ed4e9d2171174dc", 152, 129),
        (15, "96f99eebb3047df6c8c6459c43458470843ac6bb0852d6c17dcc9c338965dc11", 151, 0),
    )
    results = []
    for n, expected, count, good in cases:
        path = folder / f"c12-timeout-{n}.json"
        raw = path.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == expected, (path, "legacy timeout record"))
        data = decode(raw)
        need(data["pre"]["ok"] and data["packages"] == packages and not data.get("completed") and
             data["coreSHA"] == CORES["full/linux-arm64"] and data["plan"] == [None, 40, None] and
             data["directProtected"] == 0 and data["dnsTraffic"]["protected"] == 0, path)
        control, failed = data["trials"]
        need(control["percent"] is None and control["startup"] == control["cleanup"] == "PASS"
             and control["traffic"] and control["afterFiveSeconds"]["ok"], path)
        final = data["afterRelease"]
        need(failed["percent"] == 40 and failed["heldMax"] == failed["quota"]["cpuMax"] == "40000 100000"
             and failed["quota"]["released"] and data["error"] == failed["statusFault"]
             and failed["checks"][-1]["monotonicRaw"] - failed["origin"] >= 300 * 10**9
             and final["monotonicRaw"] >= failed["leaving"] and final["clean"] and final["dns"]
             and final["ok"] == final["network"] == (n == 14) and final["forced"] == int(n == 15), path)
        rows = [p for p in data["dnsTraffic"]["rows"] if p["start"] >= failed["origin"]]
        need(len(rows) == count and sum(p["status"] == "ok" for p in rows) == good, path)
        if n == 15:
            need(final["diagnostics"][0] == ["H45-LOG", "1", "0", "1", "0", "0"], path)
        results.append(dict(run=n, launch="FAIL", dnsAnswers=good, dnsQueries=count,
                            networkRestored=final["ok"], forced=final["forced"]))
    return results


def check_fallback_pressure(packages):
    # Keep superseded failures tied to their exact clients. They are not a
    # substitute for replaying the final client with DNS and network evidence.
    folder = REPORTS / "fallback-pressure"
    records = {
        "reference": "e171102b6863f09337e997ceddb2140596df9e7c4068ba9ff51181e9cbe172d3",
        "before-c7-1": "a8ae41bd1ce3e3160341f6757329a347563f6f84a2030ac8964e06b95a9052ea",
        "before-c7-2": "7878bd19b8f6d3362eaf3a98109cb3e258dfdf276e29dac31ecae665a9ab7c41",
        "candidate-1": "80eefbab6fa3b6547f52c6bcf80b252596ddae85401aaf6e499097e9db8eae8f",
        "candidate-2": "abb392f7b6a0b4eaa09e116beb1fbe853aafa9a035c7399e8c9e31e374aa40fc",
    }
    previous = folder / "before-c7-packages.json"
    need(sha(previous) == "01c826c3f0ec2a597aed73657ade65324ca6195b4360f12502ff5319f1ac69b1", "previous client packages")
    index = {"reference": read(REPORTS / "upgrade/reference.json"),
             "before": read(previous), "candidate": packages}
    summary = {}
    for label, expected in records.items():
        path = folder / (label + ".json")
        record = path.read_bytes()
        need(hashlib.sha256(record).hexdigest() == expected, (path, "fallback pressure record"))
        data = decode(record)
        version = label.split("-")[0]
        current = version == "candidate"
        core = ("2967ad31dda15c0461bbd7086cdd484f4344f47d5d654fb2b3b6a918d9f43afb"
                if version == "reference" else CORES["full/linux-arm64"])
        need(data["completed"] and data["coreSHA"] == core and data["pre"]["ok"] and
             data["packages"] == guest_packages(index[version], "arm64", "25.12.6", "full")
             and data["boots"] == ["vm-arm64-25.12.6-1.log"] and data["directProtected"] == 0, path)
        trials = data["trials"]
        need([t["percent"] for t in trials] == data["plan"] == [None, 40, None], path)
        for t in trials:
            status = t["start"]["polls"][-1]
            clean = t["checks"][-1]
            need(t["start"]["reply"]["ok"] and status["jobAction"] == "start" and
                 not status["jobBusy"] and not status["applyBusy"] and t["cleanup"] == "PASS"
                 and all(clean[k] for k in ("ok", "clean", "network", "dns")), path)
            if t["percent"] is None or current:
                need(t["startup"] == "PASS" and status["jobState"] == "done" and
                     status["running"] and status["enabled"] and t["traffic"] and
                     t["stop"]["polls"][-1]["jobState"] == "done", path)
            else:
                need(t["startup"] == "FAIL" and status["jobState"] == "error" and
                     not status["running"] and not status["enabled"] and not t.get("traffic") and
                     t["quota"]["cpuMax"] == "40000 100000" and t["quota"]["released"] and
                     not t["checks"][0]["ok"], path)
        result = dict(startup=[t["startup"] for t in trials], recovery=trials[1]["cleanup"])
        if current:
            ui = read(folder / (label + "-traffic.json"))
            result["lan"] = check_lan_recovery(data, ui, path)
        else:
            reply = trials[1]["start"]["polls"][-1]["utcNs"]
            times = [(point["utcNs"]-reply)/1e9 for point in trials[1]["checks"]]
            need(0 < times[0] and all(x < y for x, y in zip(times, times[1:])), path)
            first = next(s for s, point in zip(times, trials[1]["checks"]) if point["ok"])
            result["firstCleanCheckSec"] = round(first, 3)
        summary[label] = result
    return summary


def check_guest_receipts(report, path):
    # Scenario.probe uses a fresh name per request. Match the receiver log
    # before removing the extra probes around package changes. Numeric traffic
    # between requests also includes holds, diagnostics and firewall sampling.
    events = report["events"]
    captures = []
    label = (path, "guest receiver receipts")
    pool = IPv4Network("198.18.0.0/16")
    need(isinstance(events, list) and events, label)
    for index, record in enumerate(events):
        need(isinstance(record, list) and len(record) in (3, 4) and record[0] in ("A", "B")
             and isinstance(record[2], str), label)
        if len(record) == 3:
            need(record[1:] == ["DoH", "198.51.101.53"], label)
        else:
            need(record[1] == "VLESS" and type(record[3]) is int and record[3] in (443, 8443), label)
        if record[2].endswith(".lab.example.org"):
            captures.append((index, record))
    expected = []
    for seq, probe in enumerate(report["probes"], 1):
        address = probe["address"]
        need(isinstance(address, str), label)
        try:
            fake_ip = IPv4Address(address)
        except ValueError as exc:
            raise ValueError((path, "guest receipt address", seq)) from exc
        need(fake_ip in pool, label)
        expected.append((probe["exit"], f"vm{seq}", True))
        if seq == 1:
            expected.extend([(probe["exit"], "intercept4", False), (probe["exit"], "intercept6", False)])
    need(len(captures) == len(expected), label)
    previous = -1
    for (index, record), (node, name, numeric) in zip(captures, expected):
        need(record == [node, "VLESS", name + ".lab.example.org", 8443], label)
        # Router and LAN TCP precede the per-name lookup. The two extra
        # intercept tests start at DNS, without repeating the numeric probes.
        prefix = [[node, "VLESS", "198.51.100.77", 8443]] * (2 if numeric else 0)
        prefix.extend([[node, "VLESS", "198.51.101.53", 443], [node, "DoH", "198.51.101.53"]])
        start = index - len(prefix)
        need(start > previous and events[start:index] == prefix, label)
        previous = index


def check_guest_history(report, path, migration=None):
    probes = report["probes"]
    check_guest_receipts(report, path)
    if migration is not None:
        # Each real package change has a dedicated pair of traffic receipts.
        # The first and last of these also border the ordinary scenario.
        need(len(probes) == 21, path)
        for index, step in zip((0, 12, 14), migration["steps"]):
            for probe, receipt in zip(probes[index:index+2], (step["before"], step["after"])):
                state = probe["core"]
                need(state["generation"] == 1 and state["managed"] and
                     all(state.get(k) == receipt[k] for k in ("pid", "started", "active", "pending")) and
                     state.get("pendingRestart") == receipt["reason"] and
                     state["saved"] == (receipt["pending"] or receipt["active"]) and
                     probe["exit"] == receipt["route"], path)
        for i in (11, 13):
            left, right = probes[i:i+2]
            need(left["ifindex"] == right["ifindex"] and
                 all(left["core"][k] == right["core"][k] for k in
                     ("pid", "started", "active", "pending", "saved", "pendingRestart")),
                 (path, "service changed between package operations", i))
        probes = probes[1:12] + probes[16:]
    need("".join(p["exit"] for p in probes) == "ABBBBABABBBBAAAA", path)
    status = [p["core"] for p in probes]
    # The subscription changes endpoints under a stable ID. Its display
    # name stays B even where the independent receiver reports A.
    need("".join(p["route"] for p in probes) == "ABBBBBBBBBBBAAAA"
         and status[1]["active"] in report["liveStatus"]
         and "Некорректный список" in report["rejected"] and "исчез" in report["missing"]
         and "изменился" in report["stale"], (path, "LuCI selection and refusal"))
    for position in (1, 2, 5):
        sample = status[position]
        need(all(type(sample[k]) is int and sample[k] > 0 for k in ("tcp", "oldFlows")),
             (path, "held flow", position))
    for key in ("download", "background"):
        held = report[key]["heldSeconds"]
        need(type(held) in (float, int) and isfinite(held) and held > 0, (path, "held flow", key))
    # Status reports the last control operation. A just-started service can
    # already have reconciled an unchanged profile when the probe arrives.
    need([s["generation"] for s in status] == [1, 2, 2, 3, 3, 4, 5, 6, 7, 7]+[1]*6 and
         all(s["result"] in {"running", "noop", "applied", "reconciled", "restart_required"}
             and s["managed"] and s["saved"] == (s.get("pending") or s["active"])
             for s in status), path)
    # TCP routes alone cannot prove a noop, a rejected update or a rollback.
    committed = [s["active"] for s in status]
    need(len(set(committed[:10])) == 7 and committed[1] == committed[2] and committed[3] == committed[4] and
         len(set(committed[8:12])) == 1 and len(set(committed[12:])) == 1, path)
    need([i for i, s in enumerate(status) if s.get("pending")] == [9, 10, 11, 13] and
         all(s["pending"] == committed[12] != committed[8] for s in status[9:12]) and
         status[13]["pending"] not in committed, path)
    # Up to the first deliberate crash, the same process and interface serve
    # every new connection. The two boots may reuse numeric PIDs or indices.
    fw = report["vm"]["firewallOnly"]
    need(len({(s["pid"], s["started"]) for s in status[:10]}) == 1 and
         {p["ifindex"] for p in probes[:10]} == {fw["ifindex"]} and status[0]["pid"] == fw["pid"], path)
    wan = report["vm"]["wan"]
    need(wan["first"].get("exit") == "B" and "error" not in wan["first"] and
         wan["receivers"] == ["B"] and wan["pre"]["protected"] == wan["post"]["protected"] == 0 and
         0 < wan["pre"]["control"] < wan["post"]["control"], (path, "WAN traffic"))
    samples = wan["samples"]
    need(samples and all(s["jobBusy"] or s["applyBusy"] for s in samples[:-1]), (path, "first idle WAN reply"))
    last = samples[-1]
    need(last["running"] and last["enabled"] and not any(last[k] for k in
         ("jobBusy", "applyBusy", "error", "networkPending", "issue")) and
         wan["ifindex"] == wan["afterIndex"] == fw["ifindex"] and
         all(wan["before"][k] == last[k] == status[3][k] for k in ("pid", "started", "active", "generation")),
         (path, "WAN recovery"))
    snapshots = [report[side].partition("--service") for side in ("before", "after")]
    need(all(sep and net.startswith("--network") for net, sep, _ in snapshots) and
         sorted(snapshots[0][0].splitlines()) == sorted(snapshots[1][0].splitlines()), path)


def check_guest(rows, path, arch, version, profile, migration=None, require_bracket=False):
    room = 128 if arch == "mipsle" else 192
    report = read(path)
    vm = report["vm"]
    packages = guest_packages(rows, arch, version, profile)
    core = CORES[f"{profile}/linux-{arch}"]
    need(report["version"] == version and report["result"] == "PASS" and
         vm["arch"] == arch and vm["ramMiB"] == room and vm["packages"] == packages and
         len(packages) == 3 and vm["coreSHA"] == core, path)
    check_boot(vm, arch, version, 2, path)
    need(report["noop"] and report["rawConflict"]["code"] == "conflict" and
         all(report["lists"][k] for k in ("srs", "malformedRejected", "samePath")), path)
    need(report["offlineSave"] and report["activity"] and report["lists"]["applied"] == 3
         and report["stoppedAfterCrash"] and report["staleBackend"], path)
    check_guest_history(report, path, migration)
    for key in ("download", "background"):
        need(report[key]["sha256"] == STREAM and report[key]["size"] == 2097152, path)
    need(report["restartRollback"] and report["restored"] and report["journalRetired"]
         and report["legacyTraffic"] and report["returned"] == "sing-box version 1.13.21-obhod.5", path)
    dns = report["directDNS"]
    need(dns["protected"] == 0 and dns["unprotected"] > 0 and dns["lanIPv4"] and dns["lanIPv6"], path)
    need(vm["wanCycle"] and vm["firewallRestart"] and vm["firewallContention"]
         and vm["crashStopReply"] == "confirmed" and vm["disabledRecovery"]
         and vm["dnsJail"]["stale"] != vm["dnsJail"]["restored"], path)
    recovery = vm["liveRecovery"]
    firewall = vm["firewallOnly"]
    need(recovery["waitedForApply"] and recovery["coalesced"] and recovery["stopRejectedWhileBusy"]
         and recovery["observed"] == "firewall_failed" and recovery["result"] == "reconciled"
         and firewall["exit"] == "B" and all(recovery[k] == firewall[k] for k in ("pid", "ifindex")), path)
    check_stops(vm["stopOrders"], path)
    check_filters(firewall, arch, path, require_bracket)
    return core, packages


LEGACY_LITE = {
    "amd64": "3aa0b4fe4e5dd7db36af1b7f7bba0e34fe99d4cfdfa790caf949de16305ff656",
    "arm64": "82bc5954c4aa7b8be7f936e3fb53d1710573e38036309044fa841f665dd9d528",
    "mipsle": "d1077194b7916abc0d4758715258c07f2840585cb471bebf11bed93a6011b2ca",
}


def check_policy(path, arch, version, profile, core, packages):
    data = read(path)
    need(data["result"] == "PASS" and data["restored"] is True and data["arch"] == arch and
         data["version"] == version and data["profile"] == profile and
         data["ram"] == (128 if arch == "mipsle" else 192) and data["binary"] == core and
         data["packages"] == packages and data["hashes"]["sing-box"] == LEGACY_LITE[arch],
         (path, "policy binary"))
    check_boot(data, arch, version, 1, path)
    stages = []
    for filename in ("255.json", "2147483647.json", "2147483648.json", "legacy.json"):
        fixture = data["fixtures"][filename]
        digest = hashlib.sha256((json.dumps(fixture, sort_keys=True)+"\n").encode()).hexdigest()
        need(digest == data["hashes"][filename], (path, "policy input"))
    native = data["fixtures"]["2147483647.json"]
    legacy = data["fixtures"]["legacy.json"]
    need(native["tun"]["interfaces"] == ["br-lan"] and native["tun"]["selective"] is True and
         native["rules"][0]["cidrs"] == legacy["route"]["rule_set"][0]["rules"][0]["ip_cidr"]
         == ["198.51.100.77/32"], (path, "policy fixture"))
    need(len(data["stages"]) == 9, (path, "policy stages"))
    for i, stage in enumerate(data["stages"]):
        need(stage.endswith(f"STEP {i}\n") and "ABORT" not in stage, (path, "policy step", i))
        parts = re.split(r"^--(\w+)\n", stage.rsplit("STEP ", 1)[0], flags=re.M)
        stages.append(dict(zip(parts[1::2], parts[2::2])))
    for table in ("255", "2147483647", "2147483648"):
        reply = data["limits"][table]
        ok = table == "2147483647"
        actual, code = stages[0]["validate"+table].splitlines()
        need(data["fixtures"][table+".json"]["tun"]["table"] == int(table) and
             reply == decode(actual) and code == ("exit=0" if ok else "exit=2") and
             reply["result"] == ("valid" if ok else "error") and
             (ok or reply["error"]["code"] == "invalid_config" and reply["error"]["path"] == "$.tun.table"),
             (path, "table boundary"))
    started = decode(stages[1]["started"])
    need(started["result"] == "running" and 0 < started["pid"] == decode(stages[1]["status"])["pid"]
         == decode(stages[4]["stop"])["pid"], (path, "policy PID"))
    for key, name, offset in (("native", "N", 1), ("legacy", "L", 5)):
        observed = data[key]
        target = ["198.51.100.77", 8443]
        need(observed["events"] == [[name, proto, target] for proto in ("TCP", "UDP")], (path, "LAN replies"))
        start, control, end = observed["wan"]
        for proto in ("tcp", "udp"):
            direct = "control_"+proto
            selected = "selected_"+proto
            need(0 <= start[direct] < control[direct] <= end[direct] and
                 start[selected] == control[selected] == end[selected] == 0, (path, "WAN packets"))
        totals, by_rule = [], []
        for row in stages[offset:offset+3]:
            rules = row["filter"].splitlines()
            need("br-lan" in row["filter"], (path, "incoming LAN device"))
            if key == "native":
                need(not row["queues"].strip() and "jump classify" in row["filter"], (path, "nft path"))
                net = decode(row["netlink"])
                need(len(net["rules"]) == 2 and len(net["routes"]) == 4, (path, "table size"))
                for family, af in (("4", 2), ("6", 10)):
                    rule = dict(family=af, table=2147483647, owner=253, prefix=0, type=1,
                                priority=9150, mark=0x4f4249)
                    routes = [r for r in net["routes"] if r["family"] == af]
                    need(re.search(r"^9150:\s+.*fwmark 0x4f4249.*lookup 2147483647\b",
                                   row["rules"+family], re.M) and rule in net["rules"] and len(routes) == 2 and
                         all(r["table"] == 2147483647 and r["owner"] == 253 and r["prefix"] == 0 for r in routes) and
                         any(r["type"] == 6 and r["priority"] == 42761 for r in routes) and
                         any(r["type"] == 1 and r["priority"] == 10 and r["device"] == int(row["index"]) > 0
                             for r in routes), (path, "table lookup"))
                lines = [s for s in rules if re.match(r"\s*meta mark set 0x0*4f4249 counter", s)]
            else:
                net = decode(row["netlink"])
                need(all(255 < r["table"] <= 2147483647 for r in net["rules"]+net["routes"]),
                     (path, "legacy table range"))
                for af in (2, 10):
                    tables = [r["table"] for r in net["rules"] if r["family"] == af and r["priority"] == 1]
                    need(len(tables) == 1 and tables[0] != 2022 and
                         any(r["family"] == af and r["table"] == tables[0] and r["type"] == 2
                             for r in net["routes"]), (path, "legacy redirect"))
                for family in ("4", "6"):
                    ids = [int(i) for i in re.findall(r"lookup (-?\d+)", row["rules"+family])]
                    need(ids and all(0 < t <= 2147483647 for t in ids) and "dev lo " not in row["main"+family],
                         (path, "legacy table"))
                lines = [s for s in rules if re.search(r"\bqueue\b", s)]
                protocols = [re.search(r"\b(tcp|udp|icmp|icmpv6)\b", s) for s in lines]
                need(all(protocols) and [m[0] for m in protocols] == ["tcp", "udp", "icmp", "icmpv6"],
                     (path, "NFQUEUE protocols"))
            counts = [re.search(r"counter packets (\d+)", s) for s in lines]
            need(len(lines) == (1 if key == "native" else 4) and all(counts), (path, "nft counters"))
            by_rule.append([int(m[1]) for m in counts])
            totals.append(sum(by_rule[-1]))
        if key == "legacy":
            bypass = [re.search(r"ip daddr != @inet4_route_address_set counter packets (\d+)", row["filter"])
                      for row in stages[offset:offset+2]]
            need(all(bypass) and int(bypass[1][1]) >= int(bypass[0][1])+2, (path, "LAN bypass"))
        need(totals == observed["packets"] and by_rule[0] == by_rule[1] and by_rule[1][2:] == by_rule[2][2:]
             and all(a < b for a, b in zip(by_rule[1][:2], by_rule[2][:2])), (path, "LAN counters"))
        for field in ("main4", "main6", "rules4", "rules6", "tables", "netlink"):
            need(sorted(stages[offset+3][field].splitlines()) == sorted(stages[0][field].splitlines()),
                 (path, "policy restoration", field))


def startup_counts(markers, clocks, arch, upgrade):
    """Compare the guest clock from the serial console to the host's log."""
    counts = Counter(boots=0, bootsWithWait=0, readinessWaits=0, requestTimeouts=0)
    need(len(markers) == len(clocks) == 2, "startup records")
    for i, (item, row) in enumerate(zip(markers, clocks)):
        lines = item["lines"]
        need(item["boot"] == row["boot"] and HEX.fullmatch(item["sha256"]) and len(lines) >= 5 and
             lines[0] == "VM-BOOT" and lines[-1] == "VM-READY", "startup markers")
        expected = dict(arch=arch, go="go1.26.10", ipc=1, name="obhod-core", os="linux", schema=1)
        if upgrade and i == 0:
            expected.update(version="0.1.2-experimental")
        else:
            expected.update(version=VERSION, build=BUILD)
        need(decode(lines[-3]) == expected, "startup binary")
        times = []
        for line, stage in zip((lines[1], lines[-2]), ("setup", "ready")):
            m = re.fullmatch(r"VM-CLOCK "+stage+r" ([0-9]+\.[0-9]+)", line)
            need(m is not None, "startup console clock")
            times.append(float(m[1]))
        need(0 < times[0] < times[1] and all(isfinite(t) for t in times), "startup elapsed")
        if arch != "amd64":
            need(times == [point["guestSec"] for point in row["startup"]], "startup clock mismatch")
        waits = 0
        for line in lines[2:-3]:
            if line == "Command failed: Request timed out":
                counts["requestTimeouts"] += 1
            else:
                waits += 1
                need(waits <= 15 and line == f"VM-STATUS-WAIT {waits}", "readiness sequence")
        counts.update(boots=1, bootsWithWait=int(waits > 0), readinessWaits=waits)
    return counts


def check_console():
    total = Counter()
    seen = set()
    for arch in ("amd64", "arm64", "mipsle"):
        for version in ("24.10.4", "25.12.6"):
            for profile in ("full", "router"):
                name = f"{arch}-{version}-{profile}-{128 if arch == 'mipsle' else 192}.json"
                for upgrade in ((False, True) if arch == "amd64" else (False,)):
                    path = REPORTS / "startup" / ("upgrade" if upgrade else "guests") / name
                    seen.add(path)
                    data = read(REPORTS / ("upgrade/traffic" if upgrade else "guests") / name)
                    total.update(startup_counts(read(path), data["vm"]["clocks"], arch, upgrade))
    need(set((REPORTS / "startup").rglob("*.json")) == seen and total["boots"] == 32, "boot inventory")
    return dict(total)


def check_pending_wan():
    """The interrupted ARM64 run never reached its scheduled stop step."""
    path = REPORTS / "wan-arm64-24.json"
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == "73d616b66a6d90092159125b286a510668df32acf51f39a6968f1c897db157b3"
         and sha(REPORTS / "wan-recovery/previous/SHA256SUMS") == "0a27206c95e1840d9c1ee16b5ef6f32da345c814bcfcbf089131696c4c8b9a4a",
         "interrupted WAN run")
    data = decode(raw)
    sample, = data["samples"]
    need(sample["running"] is True and sample["enabled"] is True and sample["jobBusy"] is False and
         sample["applyBusy"] is False and sample["result"] == "error" and sample["issue"] == "firewall_failed"
         and sample["networkPending"] is True and all(sample[k] == value for k, value in data["before"].items())
         and data["ifindex"] == data["afterIndex"] and data["receivers"] == [data["first"]["exit"]] == ["B"]
         and data["pre"]["protected"] == data["post"]["protected"] == 0
         and data["post"]["control"] > data["pre"]["control"], "first idle WAN status")
    return {"guest": "ARM64 24.10.4 full", "firstRoute": "PASS", "firstIdleStatus": "FAIL",
            "issue": sample["issue"], "laterRecovery": "NOT_RUN", "scheduledStop": "NOT_RUN"}


def check_scheduled_stop(rows, client_files):
    """Replay of one stop while a scheduled job already owned both locks."""
    folder = REPORTS / "stop-order"
    original = ("manual_and_unrelated_operations_still_conflict", "no_deferred_stop_after_explicit_rejection",
                "stop_while_scheduled_launch_pending", "ui_stop_while_scheduled_list_check_runs")
    service = ("service_rejects_manual_writer", "service_reload_waits_for_scheduled_check",
               "service_stop_waits_for_scheduled_check", "service_unchanged_without_contention")
    inputs = {
        "before": "6f798b6077911de17b95a803096e46e1c2c9089b005e3200b40d5f0f1d86132d",
        "service-before": "b76004c7a125c8b652a9746b09bbd4ab7457e8015894874c08ed7924f37dc5ec",
        "candidate": "5755165df4188d3ee6d238bc3ce55b7c6db0b45fdef88a64a5fc440284802fee",
    }
    for label, digest in inputs.items():
        stage = folder / label
        previous = label != "candidate"
        cases = original if label == "before" else sorted(original + service)
        failed = {"before": original[2:], "service-before": service[1:3], "candidate": ()}[label]
        need(sha(stage / "inputs") == digest, "scheduled stop inputs")
        if not previous:
            for name, expected in sums(stage / "inputs").items():
                need(client_files[name] == expected, name)
        status = (stage / "status").read_text().splitlines()
        need(status == [f"{m} {int(previous)}" for m in ("apk", "opkg")], "scheduled stop exits")
        for manager in ("apk", "opkg"):
            lines = (stage / (manager + ".log")).read_text().splitlines()
            expected = [f"test_{case} (__main__.StopOrder) ... " + ("FAIL" if case in failed else "ok")
                        for case in cases]
            need(lines[:len(cases)] == expected and
                 lines[-1] == ("FAILED (failures=2)" if previous else "OK") and
                 re.fullmatch(rf"Ran {len(cases)} tests in [0-9]+\.[0-9]+s", lines[-3]), "scheduled stop tests")

    # A successful reply must come from the same call as the guest's
    # traffic and restoration evidence, with contention actually present.
    pins = {
        "amd64": ("89fa27765781dd164da27d0dc72188d39b9535e32a16f60f7b23c86c00ec932c",
                  "d6fff0296eee552762c5421798cf3bd91a625b700eb7c055956a9227cebffab6"),
        "arm64": ("4271180004f52cbebae0682caabbd2b753e41fd6d30a00616f04244b9a60fdb1",
                  "f529e1a2685e0642556a470556e862f8986f1eab50bc466ac90ac1d9e751f582"),
    }
    if EXP6:
        pins["amd64"] = (pins["amd64"][0], "7e96ed312206d69ac92d1de1985d0c1b028d5f3a6a745ab0ed216d8a5f31eb27")
        pins["arm64"] = (pins["arm64"][0], "b3c424041edb9261341839c68675d7ca9458615ce51214eea26ec1b652f40acd")
    timings = {}
    for arch, (initial, final) in pins.items():
        before = folder / "before" / (arch + ".json")
        after = folder / "candidate" / (arch + ".json")
        traffic = folder / "candidate" / (arch + "-traffic.json")
        failure = read(before)
        first, last = failure["receipt"], read(after)
        need(sha(before) == initial and failure["after"]["jobAction"] == "native-lists" and
             first["valid"] is True and first["code"] == 0 and first["ok"] is False,
             (arch, "scheduled stop refused"))
        for receipt in (first, last):
            start = receipt["timeline"][0]
            need(receipt["order"] == "stopImmediate" and start["/var/lock/obhod-job.lock"] is True and
                 start["/var/lock/obhod-apply.lock"] is True, (arch, "stop while scheduled check"))
        check_guest(rows, traffic, arch, "24.10.4", "full")
        need(sha(after) == final and read(traffic)["vm"]["stopOrders"][1] == last,
             (arch, "stop restoration report"))
        timings[arch] = last["durationMs"]
    old = folder / "service-before"
    new = folder / "candidate"
    reference = old / "reference.json"
    upgrade = read(old / "migration.json")
    refused = read(old / "reload.json")
    need(sha(reference) == "609c2f7725637f9d94a28c315fc517b068f5a18c12c90df86cdcbb4d46cbe530" and
         sha(old / "migration.json") == "d4b4f218e26b9afd90b3cdae4cffdaf24b19da10321eb2c56565970f5b840c9d" and
         sha(old / "reload.json") == "912eccae198ea862d97e97387c0ff82cc137050aa73683c1eedf9b22641dae64" and
         upgrade["packages"]["B"] == guest_packages(read(reference), "amd64", "25.12.6", "full") and
         upgrade["result"] == "INCOMPLETE" and len(upgrade["steps"]) == 1 and
         refused["failure"] == "guest: explicit Obhod reload failed" and
         refused["after"]["jobAction"] == "native-lists" and refused["after"]["jobBusy"] is True and
         refused["before"]["pid"] == upgrade["steps"][0]["after"]["pid"], "scheduled reload refusal")
    core = CORES["full/linux-amd64"]
    packages = guest_packages(rows, "amd64", "25.12.6", "full")
    migration = check_upgrade(new / "migration.json", core, packages, "25.12.6", "full")
    check_guest(rows, new / "reload-traffic.json", "amd64", "25.12.6", "full", migration, require_bracket=True)
    reload_sha = ("7e577bc787ec2c55e1a794002f1887a9cd58ea7fa316127c969371d62f36b6c1" if EXP6 else
                  "64379e848ca76b5aee99950997081f4d8da8b40d07f49f96aef78500cebd2842")
    result = read(new / "reload.json")
    need(result.get("success") is True and "failure" not in result and
         result["after"]["jobAction"] == "native-lists" and result["after"]["running"] is True and
         result["before"]["pid"] == read(new / "migration.json")["steps"][0]["after"]["pid"] and
         sha(new / "reload.json") == reload_sha, "scheduled reload result")
    return {"guardTests": 16, "refusedBefore": 2, "confirmedMs": timings, "serviceReload": "PASS"}


def check_mipsle_dns():
    """The first attempt failed. Both predeclared repetitions must be present."""
    folder = REPORTS / "mipsle-dns"
    incident = folder / "incident.json"
    data = read(incident)
    reference = folder / "reference.json"
    need(sha(incident) == "967ef882651197654f143d5ab04229da77e8b76fbce8a9f8f40d691767d99060" and
         data["result"] == "FAIL" and data["run"] == 1 and data["rcode"] == 2 and
         data["sha256"] == CORES["router/linux-mipsle"] and
         data["packages"] == sha(reference) == "6b5b3866c1839c064cdd3563d4b7e8e1f086836a281160d5f86d0efaf3298f1b" and
         data["pendingRestart"] == ["tun.strictDns"] and data["tcp"] == ["B", "B"],
         "initial MIPSLE DNS failure")
    second = folder / "repeat-2.json"
    third = folder / "repeat-3.json"
    need(sha(second) == "821d6850531884338fad51e94d6fb4409554f1d6ecf4081e64aa6332903b9a39" and
         sha(third) == "d6936856cea17bd2232e0d27b150225a8b437c4e2200c911dd06798e0a497a60" and sha(second) != sha(third),
         "independent MIPSLE DNS repetitions")
    for repeat in (second, third):
        check_guest(read(reference), repeat, "mipsle", "24.10.4", "router")
    markers = read(folder / "startup-3.json")
    counts = startup_counts(markers, read(third)["vm"]["clocks"], "mipsle", False)
    need(counts["boots"] == 2, "MIPSLE repetition boots")
    log = folder / "questions.jsonl"
    observations = [json.loads(line) for line in log.read_bytes().splitlines()]
    traffic = [(step, i, node) for step, node in enumerate("ABBBBABABBBBAAAA", 1)
               for i in range(33 if step in (9, 10, 11) else 1)]
    need(len(observations) == len(traffic) == 112 and
         len({item["answer"] for item in observations}) == 112, "MIPSLE DNS sample count")
    previous = 0
    for (step, index, node), item in zip(traffic, observations):
        need((item["stage"], item["ordinal"]) == (step, index) and
             item["result"] == "PASS" and item["expected"] == node and
             item["received"] == [node] and item["wrong"] == 0 and
             item["answer"].startswith("198.18.") and
             previous < item["start"] < item["start"] + item["elapsed"] <= item["end"],
             "MIPSLE DNS observations")
        previous = item["end"]
    need(sha(log) == "23a7a2b6c883bf5a4a238a8280400b72626911b3d27416a183d66d4e82b5686c", "MIPSLE DNS recording")
    return {"client": "0.1.21.10", "version": "24.10.4", "profile": "router", "first": "FAIL", "rcode": 2,
            "questions": len(observations), "repeat2": "PASS", "repeat3": "PASS", "admission": "CHANGES_REQUIRED"}


def check_pending_timeout(folder, packages, questions):
    """In run 2 the Native probes ended before a TCP timeout on the stock core."""
    path = folder / "pending-2-failure.json"
    detail = read(path)
    clocks = folder / "pending-2-clocks.json"
    trace = read(clocks)
    need(sha(path) == "410e6c6df73a636fdf3ec5bcee6ea5bfebfe6676affb9f8080f29becadc84e07" and
         detail["case"] == 2 and detail["result"] == "FAIL" and detail["client"] == CLIENT and
         detail["system"] == "24.10.4" and detail["ramMiB"] == 128 and detail["arch"] == "mipsle" and
         detail["profile"] == "router" and detail["coreSHA"] == CORES["router/linux-mipsle"] and
         detail["packages"] == packages and len(packages) == 3 and
         detail["legacyInputSHA"] == "d1077194b7916abc0d4758715258c07f2840585cb471bebf11bed93a6011b2ca" and
         detail["questions"] == sha(questions) and detail["nativeFirstAnswers"] == 40,
         "MIPSLE timeout inputs")
    need(detail["clocks"] == sha(clocks) and len(trace) == 2 and
         [t["boot"] for t in trace] == [f"vm-mipsle-24.10.4-{i}.log" for i in (1, 2)] and
         "end" in trace[0] and "begin" in trace[1] and "end" not in trace[1] and
         detail["completedBootClocks"] == 1 and detail["completedGuestReports"] == 0 and
         not (folder / "pending-2.json").exists(), "MIPSLE incomplete clock")
    need(detail["status"] == dict(running=True, enabled=True, jobBusy=False, applyBusy=False,
                                  jobState="done", jobAction="start", error="") and
         detail["phase"] == "legacyTraffic" and detail["operation"] == "connect" and
         detail["firstAttempt"] == 1 and detail["error"] == "TimeoutError" and
         detail["deadlineSeconds"] == 15 and detail["restoration"] == detail["laterTraffic"] == "NOT_RUN",
         "MIPSLE stock connection")
    return {"run": 2, "firstTcpAfterSwitch": "FAIL", "restoration": "NOT_RUN"}


def check_pending_dns(rows):
    """Count first DNS answers separately from complete guest recoveries."""
    packages = guest_packages(rows, "mipsle", "24.10.4", "router")
    folder = REPORTS / "mipsle-dns"
    stamps = set()
    interrupted = []
    runs = (1,) if EXP6 else (1, 2, 3, 4)
    for run in runs:
        questions_path = folder / f"pending-{run}.jsonl"
        questions = [decode(line) for line in questions_path.read_bytes().splitlines()]
        want = "ABBBBABAB" + "B" * 24 + "BBBAAAA"
        need(len(questions) == len(want) == 40, "pending DNS coverage")
        previous = 0
        for i, (q, target) in enumerate(zip(questions, want), 1):
            need(q["stage"] == i and q["ordinal"] == q["wrong"] == 0 and q["result"] == "PASS" and
                 q["received"] == [target] and q["expected"] == target and q["answer"].startswith("198.18.") and
                 previous < q["start"] < q["start"] + q["elapsed"] <= q["end"], "pending DNS first reply")
            previous = q["end"]
        stamps.add(questions[0]["start"])
        if run == 2:
            interrupted.append(check_pending_timeout(folder, packages, questions_path))
            continue
        path = folder / f"pending-{run}.json"
        data = read(path)
        vm = data["vm"]
        check_boot(vm, "mipsle", "24.10.4", 2, path)
        need(data["result"] == "PASS" and data["version"] == "24.10.4" and vm["arch"] == "mipsle"
             and vm["ramMiB"] == 128 and vm["coreSHA"] == CORES["router/linux-mipsle"]
             and vm["packages"] == packages and len(packages) == 3 and data["restored"] and data["legacyTraffic"]
             and data["returned"] == "sing-box version 1.13.21-obhod.5" and
             data["directDNS"]["protected"] == 0 < data["directDNS"]["unprotected"], "pending DNS guest")
        probes, cycles = data["probes"], data["pendingCycles"]
        need(len(probes) == 40 and len(cycles) == 12 and
             all(q["expected"] == p["exit"] and q["answer"] == p["address"]
                 for q, p in zip(questions, probes)), "pending DNS probe receipt")
        ids = set()
        ref = probes[8]["core"]
        need(ref["generation"] == 7 and all(p["ifindex"] == probes[8]["ifindex"] and
             all(p["core"][k] == ref[k] for k in ("pid", "started", "active", "generation"))
             for p in probes[8:34]), "pending DNS changed active state")
        for i in range(12):
            save, back = probes[9+2*i:11+2*i]
            saved, discarded = save["core"], back["core"]
            need(cycles[i] == dict(n=i, saved=save["address"], back=back["address"]) and
                 saved["pending"] and saved["pending"] != ref["active"] and saved["pendingRestart"] == ["tun.strictDns"]
                 and not discarded.get("pending") and not discarded.get("pendingRestart"), "pending DNS discard")
            ids.add(saved["pending"])
        last = probes[33]["core"]["pending"]
        need(len(ids) == 12 and last and last not in ids and all(p["core"]["pending"] == last for p in probes[33:36])
             and probes[36]["core"]["active"] == last and not probes[36]["core"].get("pending"), "pending DNS restart")
    need(len(stamps) == len(runs), "pending DNS duplicate guest")
    completed = [n for n in runs if n != 2]
    return {"client": CLIENT, "runs": len(runs), "completed": completed, "failed": interrupted,
            "confirmedSaveDiscardPairs": 12 * len(completed), "firstAnswers": 40 * len(runs)}


def check_reconcile_receipts():
    """Test the visible operation counter without changing the candidate source archive."""
    folder = REPORTS / "wan-recovery/operation"
    need(sha(folder / "test.go") == "5a96431985841d90e34ca982ad6ddce83122950a4ff7c8e9729cad6509a7e762",
         "reconcile operation test")
    checks = {"pure": "4cbbd18569531cbf78435f8cb645eb9366e74f9ec11268ce10417eece3fd2465",
              "race": "7bf5347b583113b37f44eb0921d75eb1dc80969e3d6df866fc30fbec38d1517c"}
    for mode, digest in checks.items():
        log = folder / (mode + ".log")
        lines = log.read_text().splitlines()
        need(len(lines) == 42 and lines[-2] == "PASS" and lines[-1].startswith("ok ") and
             all(lines[i] == "=== RUN   TestReconcileOperationReceipt" and
                 lines[i+1].startswith("--- PASS: TestReconcileOperationReceipt (") for i in range(0, 40, 2)) and
             sha(log) == digest, "reconcile operation coverage")
    return {"pure": 20, "race": 20}


def check_idempotent_refresh(trace, operation, pid, prior_state):
    # Operation identifies a change to the UI receipt. Reconcile increments
    # it on failure and when clearing networkPending, not on a clean refresh.
    old, new = trace[0]["fw4State"], trace[-1]["fw4State"]
    need(old == prior_state and old.isdecimal() and new.isdecimal() and old != new and
         any(t["fw4State"] == "-" for t in trace) and
         any(t["fw4State"] == new and t.get("fw4Lock") == f"{pid}/obhod-core" for t in trace) and
         all(not t.get("error") and t["result"] == "reconciled" and not t["networkPending"] and
             t["operation"] == operation for t in trace), "WAN refreshed without pending error")


def check_wan_recovery(rows, previous=False, *, repeat=False):
    """Keep the first idle reply distinct from recovery after releasing the lock."""
    folder = REPORTS / "wan-recovery"
    expected_core = (CORES_EXP5 if previous else CORES)["full/linux-arm64"]
    if repeat:
        need(EXP6 and not previous, "WAN repeat profile")
        folder = folder / "repeat"
    if previous:
        folder = folder / "previous"
        need(sha(folder / "packages.json") == "eed1ecfbb4f480f6fbe41a9fad91aa7a957efaf5e3199a40407ded5d2c325dbe",
             "WAN previous client")
        rows = read(folder / "packages.json")
    summary = {}
    versions = ("24.10.4",) if repeat else ("24.10.4", "25.12.6")
    for version in versions:
        packages = guest_packages(rows, "arm64", version, "full")
        identity, stamp, pending, forced, counts = None, 0, 0, 0, 0
        last_operation, last_state = 0, None
        clean = []
        for index in range(1, 7):
            path = folder / f"{version}-{index}.json"
            incident = previous and version == "25.12.6" and index == 2
            d = read(path)
            control = index > 4
            need(d["mode"] == ("forced" if control else "wan") and d["index"] == index and
                 d["started"] > stamp and d["coreSHA"] == expected_core and
                 d["packages"] == packages and len(packages) == 3, "WAN recovery inputs")
            stamp = d["started"]
            first = d["first"]
            start, end = first["samples"][-1], d["end"][-1]
            identity = identity or first["before"]
            need(first["before"] == identity and set(identity) == {"pid", "started", "active", "generation"}
                 and all(x[k] == v for x in (start, end) for k, v in identity.items())
                 and first["ifindex"] == first["afterIndex"] == d["endIf"] > 0
                 and start["operation"] >= last_operation and start["operation"] > 0, "WAN recovery identity")
            need(all(x["jobBusy"] or x["applyBusy"] for x in first["samples"][:-1] + d["end"][:-1]) and
                 all(x["running"] and x["enabled"] and not x["error"] and x["jobBusy"] is False
                     and x["applyBusy"] is False for x in (start, end)), "WAN first idle point")
            need(first["first"]["exit"] == "B" and first["receivers"] == ["B"] and
                 first["pre"]["protected"] == first["post"]["protected"] == 0 and
                 first["pre"]["control"] < first["post"]["control"], "WAN recovery first receiver")
            trace = d["trace"]
            need(len(trace) > 2 and all(a["ms"] < b["ms"] for a, b in zip(trace, trace[1:])) and
                 all(not x.get("sampleError") and x["pid"] == identity["pid"] and
                     x["generation"] == identity["generation"] and int(x["ifindex"]) == d["endIf"]
                     for x in trace), "WAN IPC series")
            if start["operation"] == last_operation:
                need(EXP6 and not previous and not control and end["operation"] == last_operation,
                     "WAN recovery identity")
                check_idempotent_refresh(trace, last_operation, identity["pid"], last_state)
                clean.append(index)
            last_operation, last_state = end["operation"], trace[-1].get("fw4State")
            blocked = [x for x in trace if x["networkPending"]]
            need(all(x["error"] == {"code": "firewall_failed", "reason": "cannot acquire fw4 lock"}
                     and x["result"] == "error" for x in blocked), "WAN pending reason")
            need(d["endMs"] - d["durationMs"] >= 7900 and end["result"] == "reconciled" and
                 not end["networkPending"] and not end["issue"] and trace[-1]["networkPending"] is False and
                 trace[-1]["result"] == "reconciled" and not trace[-1].get("error") and
                 end["operation"] == trace[-1]["operation"] >= start["operation"], "WAN recovery status")
            if control:
                need(start["result"] == "error" and d["firstCheck"] == "FAIL" and start["networkPending"] is True and
                     start["issue"] == "firewall_failed" and start["operation"] < end["operation"] and
                     any(x.get("fw4Lock", "").endswith("/guest") for x in blocked) and
                     blocked[0]["ms"] < d["releasedMs"] and
                     any(x["ms"] >= d["releasedMs"] and x["ms"] > blocked[-1]["ms"]
                         and x["result"] == "reconciled" for x in trace),
                     "WAN delayed release")
                forced += 1
            elif incident:
                need(sha(path) == "92cd6dd72d71278e526951766d3873c20f6c3fd89fead665114aafff87ec21fc" and
                     d["firstCheck"] == "FAIL" and start["networkPending"] is True and
                     start["issue"] == "firewall_failed" and start["operation"] < end["operation"] and
                     blocked and first["reason"] == "cannot acquire fw4 lock", "WAN initial failure")
                pending += 1
            else:
                need(d["firstCheck"] == "PASS" and not start["networkPending"] and "releasedMs" not in d and
                     start["result"] == "reconciled" and not start["issue"],
                     "WAN ordinary first status")
                pending += bool(blocked)
            need(d["checks"] == dict(identity=True, index=True, recovered=True, first=not incident,
                                     reply=True, check=True, live=True), "WAN recovery receipt")
            counts += len(trace)
        summary[version] = dict(wan=4, firstIdleFailures=[2] if previous and version == "25.12.6" else [],
                                transientDuringWan=pending, forced=forced, recovered=6, observations=counts)
        if EXP6 and not previous:
            summary[version]["unchangedReceipt"] = clean
            if version == "24.10.4":
                digest = ("e5d3513adff50225821eb09e74b46bd305b0b892221e177852d2d26ff9ad7779" if repeat else
                          "488716f6b1eac17ef575b1bd9b1fd41be51fdcdac1a70b40b6a0a79db06a2f1d")
                need(clean == [3] and sha(folder / "24.10.4-3.json") == digest, "WAN clean refresh receipt")
            else:
                need(not clean, "unexpected unchanged operation")
            if repeat:
                initial = read(folder.parent / "24.10.4-6.json")
                need(initial["started"] < read(folder / "24.10.4-1.json")["started"] and
                     initial["first"]["before"]["started"] != identity["started"], "independent WAN diagnostic")
    return summary


def check_recovery_order(rows):
    """Never substitute a later completion for the interrupted WAN attempt."""
    folder = REPORTS / "recovery-order"
    info = read(folder / "first.json")
    vm = "mipsle-25.12.6"
    failed = "control returned during a competing apply"
    core = CORES["router/linux-mipsle"]
    packages = guest_packages(rows, "mipsle", "25.12.6", "router")
    agent = "fa832b7573e16138648a774e79441efbe6aa2ccbe4ee4de83cb8a83a76c1a8e2"
    source = "33fad42f9a5451f5e78e28dd6cbfd1e42c99a79f0fb4e1f2e493855ef05f63b6"
    inputs = [agent, core, sha(PACKAGES / "openwrt/SHA256SUMS"),
              "8c3f440c74363e27da5ff3f8456319a3bbda3e09e20b71f12b2365c24bdec0a1",
              "e87714fc900c13cce046eadd13da9ae4cd4f78af79682a0f4d7d4dd299f598c7",
              "02c02c9a006dc8bbae4c5d1fc5e7342dbe380d41e094ef2189b1e01504d13aa0"]
    need(info == dict(result="FAIL", message=failed, started="2027-01-01T23:14:34.0848533Z",
                      ended="2027-01-01T23:17:41.4446335Z", inputs=[inputs] * 3,
                      logSHA="0186aabc2b429407a2a0aaf1fd5940a922986d7325446c6e788c594580aabc06",
                      bootSHA="8987e7071446139066ee6d4f64f3b7f2b0b9848cf1597ed90ab8789a00a2a13b"),
         "interrupted recovery")
    clocks = read(folder / "clocks.json")
    need(len(clocks) == 1 and clocks[0]["boot"] == "vm-" + vm + "-1.log" and "end" not in clocks[0] and
         sha(folder / "clocks.json") == "b605e8434f17c20ed1ab3f75ee31e8c908155124946d49b4f3ee2db755d451cd",
         "incomplete recovery clock")
    for op, pin in (("restart", "5d00c3aad5da4f4a754b78d6cc2b474d3370a952e4295de80266718064e52740"),
                    ("reload", "a22c96966e682b655731b6539eeb0836ad0fad9a0e28463d60a02a3b50caa83d")):
        path = folder / f"traffic-{vm}-{op}.json"
        window = read(path)
        need(window["result"] == "PASS" and window["operation"] == op and
             window["receivers"] == ["B"] * window["samples"] and window["firstAfter"]["exit"] == "B" and
             window["before"]["protected"] == window["after"]["protected"] == 0 and sha(path) == pin,
             "pre-interruption firewall")
    wan = read(folder / "wan.json")
    need(wan["receivers"] == ["B"] and wan["first"]["exit"] == "B" and
         wan["ifindex"] == wan["afterIndex"] > 0 and wan["pre"]["protected"] == wan["post"]["protected"] == 0 and
         wan["pre"]["control"] < wan["post"]["control"] and
         sha(folder / "wan.json") == "0391762a62549af43cd854e81b54793bee1447b60af5eecd76657393f0596c1c",
         "pre-interruption WAN")
    repeat = folder / "repeat.json"
    check_guest(rows, repeat, "mipsle", "25.12.6", "router", require_bracket=True)
    completed = read(REPORTS / "guests" / (vm + "-router-128.json"))
    # Both repeats used independent QEMU instances. Their time windows overlap.
    identities = {wan["before"]["started"]}
    prior = clocks[0]["begin"]["utcUs"]
    for data in (completed, read(repeat)):
        clock = data["vm"]["clocks"]
        start = data["vm"]["wan"]["before"]["started"]
        need(start not in identities and clock[0]["begin"]["utcUs"] > prior, "independent recovery repeats")
        identities.add(start)
        prior = clock[0]["begin"]["utcUs"]
    variants = [
        ("126b641b4087d5e3673ec528a65957c950fad66230592a42631f86cfc6c12cdb",
         "26372552978e3c8b24b698859a118c37cf78fe7a2b580ac5db89a26d2b77ee02",
         "2b172aa76c9518fb871e373c4de64edc9ee770b3430dfd24bb67fb286af46018",
         "f2fff460ddf565f2a9c461f6446b57384220b004dcfbf5b1c140962ecf4a6580"),
        ("12f42c0646b6f5171a593064aea2b0ee6cfe4516e150d1071d4f246946fe6c9d",
         "cdddfecc0b365fe39c85dcf564d55e75acc6eb8940c0817852bfcdf4c9c941ee",
         "bf72371ec34f03b193c7fdc2128013e58a9116282c653fd616732ff95e4a614d",
         "fe2d540066e37edd71a8f9393aca0a9e0129c9554466c25722c116072f59ef82"),
    ]
    for n, (helper, raw, clean, report_hash) in enumerate(variants, 1):
        need(sums(folder / f"fixture-{n}.sha256") ==
             {"baseline": agent, "guest-mipsle": helper, "original": source, "agent.patch": raw} and
             sha(folder / f"fixture-{n}.patch") == clean, "queue diagnostic inputs")
        path = folder / f"join-{n}.json"
        data = read(path)
        c = data["contention"]
        state, extra, recovered = c["stable"], c["extra"], c["contention"]
        need(data["result"] == "PASS" and data["lab"] == "H59-only" and
             data["version"] == c["version"] == "25.12.6" and c["arch"] == "mipsle" and c["ramMiB"] == 128 and
             c["kernelSHA"] == GUEST_KERNELS["mipsle", "25.12.6"] and c["coreSHA"] == core and
             c["packages"] == packages and c["wan"]["receivers"] == ["B"], "queue diagnostic scope")
        need(state == c["original"] == c["wan"]["before"] and recovered["pid"] == state["pid"] and
             recovered["ifindex"] == c["wan"]["afterIndex"] and recovered["observed"] == "firewall_failed" and
             recovered["result"] == "reconciled" and recovered["stopRejectedWhileBusy"] is True and
             data["post"] == dict(exit="B", pid=state["pid"], ifindex=recovered["ifindex"]),
             "queue recovery identity")
        need(extra["early"] == (3 if n == 1 else 1) and extra["extraWaiters"] == 0 and extra["extraMs"] > 0 and
             extra["heldThroughStop"] is True and extra["temporaryFailureObserved"] is True and
             (n == 1 or (extra.get("owner") == "recover wan" and extra.get("originalBranch") == failed)) and
             sha(path) == report_hash, "joined recovery receipt")
    return {"first": "FAIL", "originalOwner": "unknown", "completeRepeats": 2, "syntheticJoins": [3, 1]}


def check_guests(rows):
    total = 0
    for version in ("24.10.4", "25.12.6"):
        for arch in ("amd64", "arm64", "mipsle"):
            for profile in ("full", "router"):
                room = 128 if arch == "mipsle" else 192
                name = f"{arch}-{version}-{profile}-{room}.json"
                core, packages = check_guest(rows, REPORTS / "guests" / name, arch, version, profile, require_bracket=True)
                check_policy(REPORTS / "policy" / name, arch, version, profile, core, packages)
                if arch == "amd64":
                    migration = check_upgrade(REPORTS / "upgrade" / name, core, packages, version, profile)
                    check_guest(rows, REPORTS / "upgrade/traffic" / name, arch, version, profile, migration,
                                require_bracket=True)
                total += 1
    return total


REFERENCE = {
    "router/windows-amd64": "c6b29ac1af2f855fa9f183fe0fe542febd353620c0b6a7ea03a63a4e26a4c4a9",
    "router/linux-amd64": "cb81496fba0f7a6e4cf9e6b8db8a3da88a0d91b7dd78a290e2cd1de6db068649",
    "full/windows-amd64": "ab2cfe680168e0399bad4b7a4cb04c20b3356705f089911ffd0255ad05cf3c26",
    "full/linux-amd64": "ea5b16d4ea9007b311d5f07ce19711d57a66470bcee023bb98ca06b86de5d240",
}
BULK_HASH = "341aacac661ccb210720bedaa9ead5d668fe5ea41a73532fc147c71e34040df1"
BENCH_LISTS = {
    "small": "90ce2cde92963e65345eade33e9d29306ef409111d086db0daa6e1561081fb8b",
    "small2": "6e30183229982786836e0f8848cc843ef21178baa9bd9765f6ad9714f34be41a",
    "large": "44b7ad996a934caaffa636a9261ae3530aee14e717ccf21d6b73ad5cddfef7a1",
    "large2": "2c10a0b05c8558498972c7c209d3ee241012438c931929f16fd382b45b90330b",
}


def distribution(values, path):
    need(values and all(type(t) in (int, float) and isfinite(t) and t > 0 for t in values), path)
    ordered = sorted(values)
    return dict(n=len(values), min=ordered[0], max=ordered[-1], mean=mean(values),
                **{f"p{p}": ordered[ceil(len(values) * p / 100) - 1] for p in (50, 95, 99)})


def check_trial_samples(data, system, path):
    rows = data["samples"]
    tags = (["idle", "before", "large", "large2", "small", "preChanges"] +
            [f"change{i}" for i in range(10, 101, 10)] + ["held", "drained", "after", "idleEnd"])
    generations = [1, 1, 2, 3, 4, 4, *range(14, 105, 10), 104, 104, 104, 104]
    need([r["tag"] for r in rows] == tags and [r["generation"] for r in rows] == generations, path)
    counters = ("rss", "fd", "threads", "MemAvailable") if system == "linux" else (
        "workingSet", "handles", "privateBytes")
    for r in rows:
        g = r["go"]
        need(r["checks"] == 50 and r["active"] == f"rev{r['generation']}" and
             r["pid"] > 0 and r["cpuAll"] == r["cpu"] >= 0 and isfinite(r["cpu"]) and
             0 < r["tMs"] <= data["elapsedMs"] and g["probeTimers"] == 1 and
             min(g["heap"], g["goroutines"], g["mallocs"], g["totalAlloc"]) > 0 and
             min(g["gc"], g["pauseNs"], g["oldGenerations"], g["heldOutbounds"], r["oldFlows"]) >= 0 and
             all(type(r[k]) is int and r[k] > 0 for k in counters + ("peak",)), path)
    for a, b in zip(rows, rows[1:]):
        need(a["tMs"] < b["tMs"] and a["cpu"] <= b["cpu"] and
             all(a["go"][k] <= b["go"][k] for k in ("gc", "pauseNs", "mallocs", "totalAlloc")), path)
    need(data["peak"] == max(max(r["peak"], r[counters[0]]) for r in rows), path)
    begin, held = rows[5], rows[-4]
    need(held["oldFlows"] >= 4 and held["go"]["oldGenerations"] >= 4 and
         all(r["oldFlows"] == 0 and no_retired(r["go"]) for r in rows[-3:]), path)
    churn = data["updates"]
    need(churn["cpuSeconds"] == held["cpuAll"] - begin["cpuAll"] and
         churn["wallMs"] == held["tMs"] - begin["tMs"] and churn["checks"] == 0, path)


def check_trial_delivery(part, path):
    bulk = part["bulk"]
    need(part["deliveryResult"] == "PASS" and bulk["bytesEach"] == 16 << 20 and
         bulk["sha256"] == BULK_HASH and len(bulk["rawMs"]) == 3 and min(bulk["rawMs"]) > 0 and
         0 <= bulk["cpuSeconds"] and isfinite(bulk["cpuSeconds"]) and
         bulk["mibSec"] == distribution([16000 / t for t in bulk["rawMs"]], path), path)
    for kind in ("http", "dns", "udp"):
        series = part[kind]
        need(not series["errors"] and len(series["rawMs"]) == 200 and
             series["ms"] == distribution(series["rawMs"], path) and
             0 <= series["cpuSeconds"] and isfinite(series["cpuSeconds"]) and
             isfinite(series["seconds"]) and series["seconds"] > 0 and
             series["rate"] == 200 / series["seconds"], path)


def check_trial_clock(data, raw, path):
    options = dict(repeat=7, start=0, samples=200, changes=100, large=100000,
                   duration=2, period=0.2, idle=1, bulk=3)
    if raw:
        options["host_clock"] = True
        need(data["options"].get("host_clock") is True and data["hostClock"] == "CLOCK_MONOTONIC_RAW" and
             data["harness"] == "23fb13e88e439b581a239c5c6470b323c729502ee365f2ebf06566bb3dda9c64" and
             data["benchstats"] == "ee959fc5836edb63ac169535a10a343a99699f428cc26fd2a55342a81fdc6153" and
             type(data["perfElapsedMs"]) in (int, float) and
             isfinite(data["perfElapsedMs"]) and data["perfElapsedMs"] > 0,
             (path, "raw comparison clock"))
    else:
        need(data["harness"] == "054167d7b38f32c47fcc23dc0234bd851edf08f603ec0a2a3954ebe5e638874d" and
             all(k not in data for k in ("hostClock", "perfElapsedMs", "benchstats")),
             (path, "original comparison clock"))
    need(data["options"] == options, (path, "comparison options"))


def check_trial(path, key, label, trial, raw=False):
    data = read(path)
    version = decode(data["version"])
    old = label == "A"
    need(data["profile"] == f"native-{label}" and type(data["trial"]) is int and data["trial"] == trial and
         data["sha256"] == (REFERENCE if old else CORES)[key] and version["arch"] == "amd64" and
         version["os"] == key.split("/")[1].split("-")[0] and
         data["platform"].lower().startswith(version["os"] + "-") and
         version["go"] == "go1.26.10" and version["ipc"] == 1 and
         version["version"] == ("0.1.2-experimental" if old else VERSION) and
         (old or version["build"] == BUILD), path)
    check_trial_clock(data, raw, path)
    need(all(data[k]["sha256"] == v for k, v in BENCH_LISTS.items()), path)
    need(data["result"] == data["continuity"] == data["firstRoute"] == "PASS" and
         not data["early"] and len(data["probeTimesMs"]) == 50 and not data["incompleteChecks"] and
         [data[k]["count"] for k in ("small", "large", "large2", "small2")] == [100, 100000, 100000, 101] and
         0 < data["startMs"] < data["elapsedMs"] and isfinite(data["elapsedMs"]), path)
    audit, samples = data["audit"], data["samples"]
    need([r["exit"] for r in audit] == list("BAA"+"BA"*50) and
         len({r["pid"] for r in audit+samples}) == 1 and
         all(row["active"] == f"rev{i}" and row["generation"] == i and row["decisionMs"] >= row["ackMs"] >= 0
             for i, row in enumerate(audit, 2)), path)
    need(audit[:3] == [data[k] for k in ("replaceLarge", "replaceLarge2", "replaceSmall")], path)
    check_trial_samples(data, version["os"], path)
    updates = data["updates"]
    need(updates["changes"] == 100 and updates["savedTransfers"] == 4 and updates["backgroundErrors"] == 0 and
         updates["background"] and all(r[2] in ("A", "B") for r in updates["background"]), path)
    need(updates["transfers"] == [dict(when=i, ok=True, bytes=16 << 20, sha256=BULK_HASH)
                                  for i in (0, 25, 50, 75)], path)
    for name, field in (("decisionsMs", "decisionMs"), ("ackMs", "ackMs"), ("applyingMs", "applyMs")):
        need(updates[name] == distribution([r[field] for r in audit[3:]], path), path)
    need(updates["backgroundMs"] == distribution([r[1] for r in updates["background"]], path), path)
    for part in (data["before"], data["after"]):
        check_trial_delivery(part, path)
    return datetime.strptime(data["startedUtc"], "%Y-%m-%dT%H:%M:%SZ")


def check_pairs():
    # Keep trial zero (the unscored warm-up) and every raw row in each order.
    expected = set()
    starts = set()
    for key in REFERENCE:
        profile, target = key.split("/")
        for folder in ([target, target+"-raw"] if target == "linux-amd64" else [target]):
            prior = None
            for reverse in (False, True):
                root = REPORTS / "pairs" / folder / profile / ("AB" if reverse else "BA")
                for i in range(7):
                    for side in ("AB" if (i % 2) != reverse else "BA"):
                        path = root / f"native-{side}-{i}.json"
                        expected.add(path)
                        stamp = check_trial(path, key, side, i, folder != target)
                        need(stamp not in starts and (prior is None or stamp > prior),
                             (path, "comparison order"))
                        starts.add(stamp)
                        prior = stamp
    need(set((REPORTS / "pairs").rglob("*.json")) == expected, "paired trial inventory")
    return len(expected)


def check_retention_reading(row, prior, windows, label):
    go = row["go"]
    cumulative = ("totalAlloc", "mallocs", "gc", "pauseNs")
    need(all(type(go[k]) is int and go[k] >= 0 for k in cumulative) and
         0 < go["heap"] <= go["totalAlloc"] and go["goroutines"] > 0 and
         0 < row["sampleMs"] and row["cpu"] >= 0, (label, "retention resources"))
    if prior is not None:
        need(row["cpu"] >= prior["cpu"] and all(go[k] >= prior["go"][k] for k in cumulative),
             (label, "retention counter reset"))
    if windows:
        kinds = row["handleTypes"]
        need(min(row["handles"], row["workingSet"], row["privateBytes"]) > 0 and
             "File" in kinds and "Thread" in kinds and
             all(type(n) is int and n > 0 for n in kinds.values()), (label, "retention handles"))
        # Handle classification and the count are separate, non-atomic reads.
        if row["tag"] not in ("load", "released"):
            need(row["osThreads"] > 0, (label, "retention threads"))
    else:
        need(min(row["fd"], row["pss"], row["rss"], row["groupBytes"], row["threads"]) > 0
             and row["anon"] >= 0 and row["memoryEvents"]["oom"] == row["memoryEvents"]["oom_kill"] == 0,
             (label, "retention Linux"))


def check_retained_process(path, binary_hash, system, cycles, changes):
    data = read(path)
    windows = system == "windows"
    need(data["sha256"] == binary_hash and data["result"] == "PASS" and data["exit"] == 0 and
         data["diagnostic"] is False and data["platform"].lower().startswith(system) and
         data["harness"] == "d519951c10b027bb965cf5d74fde4cf59662a5e6621ae18a14125fd5f25a5793" and
         data["gomaxprocs"] == ("16" if windows else "4") and
         data["groupMiB"] == (None if windows else 192), path)
    need(data["changes"] == changes and data["idle"] == 35 and data["finalIdle"] == 90 and
         data["elapsedSec"] >= (cycles-1)*35 + 90, (path, "retention duration"))
    need(len(data["cycles"]) == cycles, path)
    for i, c in enumerate(data["cycles"], 1):
        need(c["cycle"] == i and c["ackMs"]["n"] == c["applyMs"]["n"] == changes and
             c["sha256"] == STREAM and c["idleSec"] >= 35, (path, i))
        for metric in ("ackMs", "applyMs"):
            times = c[metric]
            need(0 <= times["min"] <= times["p50"] <= times["p95"] <= times["p99"] <= times["max"]
                 and times["min"] <= times["mean"] <= times["max"], (path, "retention timing", i))

    # Check the in-load samples every 50 changes, even when all idle
    # snapshots and the final counters look plausible.
    samples = data["samples"]
    period = ["load"]*(changes//50) + ["held", "released", "idle"]
    need([s["tag"] for s in samples] == ["startup"] + period*cycles + ["final"],
         (path, "retention phases"))
    # The transfer finishes *after* the held snapshot. Both rests, including
    # the final 90 s, are timed from the end of that transfer (not additive).
    for i in range(1, cycles+1):
        end = i * len(period)
        held, released, idle = samples[end-2:end+1]
        need(released["seconds"] - held["seconds"] >= 2 and
             idle["seconds"] - held["seconds"] >= data["idle"], (path, "retention idle", i))
        if i == cycles:
            need(samples[-1]["seconds"] - held["seconds"] >= data["finalIdle"],
                 (path, "retention final rest"))
    previous = -1
    count = 0
    for i, row in enumerate(samples):
        if row["tag"] == "load":
            count += 1
        expected = dict(applied=count*50, routeChecks=count, noop=count, conflicts=count, rejected=count)
        need(row["changes"] == count*50 and row["counts"] == (expected if count else {}) and
             row["cycle"] == min(cycles, (i-1)//len(period)+1) and
             previous < row["seconds"] <= data["elapsedSec"], (path, "retention counters", i))
        previous = row["seconds"]
        check_retention_reading(row, samples[i-1] if i else None, windows, (path, i))
        need(type(row["go"]["probeTimers"]) is int and row["go"]["probeTimers"] == 1, (path, "probe timer", i))
        if row["tag"] in ("load", "held"):
            need(row["tcp"] > 0 and row["old"] > 0 and row["go"]["oldGenerations"] > 0, (path, "held flow", i))
        else:
            need(row["old"] == row["tcp"] == row["udp"] == 0 and no_retired(row["go"]),
                 (path, "released flow", i))
        if row["tag"] in ("idle", "final"):
            need(row["go"]["goroutines"] <= samples[0]["go"]["goroutines"] + 2, (path, "idle goroutines"))
    need(data["counts"] == samples[-1]["counts"] and count*50 == cycles*changes, path)
    if not windows:
        need(data["events"]["oom"] == data["events"]["oom_kill"] == 0 and data["groupPeak"] > 0, path)
    metric = "handles" if windows else "fd"
    values = [s[metric] for s in samples if s["tag"] == "load"]
    mid, late = len(values)//2, len(values)//5
    delta = median(values[-late:]) - median(values[mid:mid+late])
    growth = data["growth"]
    need(growth["metric"] == metric and growth["inLoad"] == distribution(values, path) and
         growth["midToEnd"] == delta <= (24 if windows else 3) and
         growth["idle"] == [s[metric] for s in samples if s["tag"] == "idle"], (path, "resource trend"))
    return count*50


def check_retention(folder, hashes):
    summaries = {}
    for system, cycles, changes in (("windows", 6, 5000), ("linux", 5, 2000)):
        for profile in ("full", "router"):
            path = REPORTS / folder / f"{system}-{profile}.json"
            key = f"{profile}/{system}-amd64"
            summaries[path.stem] = check_retained_process(path, hashes[key], system, cycles, changes)
    return summaries


@lru_cache(maxsize=32)
def soak_digest(size):
    block = bytes(range(256)) * 128
    h = hashlib.sha256()
    for _ in range(size // len(block)):
        h.update(block)
    return h.hexdigest()


def check_long_streams(side, cores):
    """A retained generation must disappear with its last stream, even under current traffic."""
    path = REPORTS / "long-streams" / (side + ".jsonl")
    records = [decode(line) for line in path.read_bytes().splitlines()]
    need([r["seq"] for r in records] == list(range(1, len(records) + 1)) and
         all(a["elapsed"] <= b["elapsed"] for a, b in zip(records, records[1:])), "long stream sequence")
    events = {}
    for record in records:
        events.setdefault(record["event"], []).append(record)
    start, = events["start"]
    model, = events["model"]
    stop, = events["exit"]
    result, = events["result"]
    need(start["sha256"] == cores["full/linux-amd64"] and start["limit"] == 192 << 20 and
         start["pilot"] is False and start["gomaxprocs"] == "2" and
         model["script"] == "97ebfb748be79ef75a54c2e622d5464ef6ecb21466bf11dc150f5f50bcea4cb3",
         "long stream identity")
    need(stop == records[-2] and stop["code"] == 0 and stop["routesRestored"] is True and
         result == records[-1] and result["result"] == "PASS", "long stream shutdown")

    # The four checksums are recomputed from the known local echo pattern.
    payload = bytes(range(256)) * 128
    expected = hashlib.sha256(payload * 182).hexdigest()
    bulk, = events["bulk"]
    need(bulk["expected"] == expected and bulk["digests"] == [expected] * 4 and
         bulk["elapsedSec"] >= 1800 and result["totals"]["usefulBytes"] == len(payload) * 4 * 182,
         "long stream payload")
    retained = [61, 48, 36, 22, 12, 8]
    need(model["retained"] == retained and model["final"] == 42 and
         [(r["step"], r["kept"]) for r in events["echo"]] ==
         [(i, max(42, retained[min(5, i // 6)])) for i in range(181)] + [(181, 34)], "long stream continuity")
    need(len(events["apply"]) == result["totals"]["applied"] == 8 and
         len(events["lists"]) == 8 and len(events["connect"]) == result["totals"]["tcp"] == 327,
         "long stream counts")
    for i, item in enumerate(events["lists"]):
        digests = item["sha256"]
        need(len(digests) == 9 and all(HEX.fullmatch(h) for h in digests) and
             item["updated"] == (i or None), "long stream list inputs")
        if i:
            prior = events["lists"][i - 1]["sha256"]
            need([k for k, pair in enumerate(zip(prior, digests)) if pair[0] != pair[1]] == [i],
                 "long stream list refresh")
    for i, change in enumerate(events["apply"], 1):
        first = records[change["seq"]]
        need(change["to"] == i and change["generation"] == i + 1 and change["active"] == f"r{i}" and
             change["result"] == "applied" and not change["error"] and
             first["event"] == "connect" and first["revision"] == i, "long stream first request")
    for conn in events["connect"]:
        label = "AB"[conn["revision"] % 2]
        need(conn["expected"] == conn["actual"] == label and conn["receiver"] == [label],
             "long stream receiver")
    phases = [("startup", 0, 0), ("base", 0, 0), ("initial", 61, 0)]
    for tick in range(0, 181, 6):
        old = retained[min(tick // 6, 5)]
        phases.append((f"hold-{tick}", max(42, old), old))
    phases += [("penultimate", 35, 1), ("retired", 34, 0), ("closed", 0, 0)]
    points = events["sample"]
    need(len(points) == len(events["interface"]) == len(phases) and
         all(r["index"] == start["index"] for r in events["interface"]), "long stream samples")
    for sample, (phase, total, old) in zip(points, phases):
        go = sample["go"]
        counts = sample["cgroup"]["events"]
        need((sample["phase"], sample["tcp"], sample["old"]) == (phase, total, old) and
             go["oldGenerations"] == go["heldOutbounds"] == int(old > 0) and
             sample["pid"] == start["pid"] and sample["started"] == start["started"] and
             counts["oom"] == counts["oom_kill"] == 0, "long stream generation")
    elapsed = {p["phase"]: p["elapsed"] for p in points}
    need(elapsed["hold-180"] - elapsed["hold-30"] >= 1495, "long stream observation interval")
    before, end = (points[i]["proc"]["fd"] for i in (1, -1))
    need(before == end and points[-1]["go"]["probeTimers"] == 1, "long stream release")
    # Each System TUN echo uses a local socket pair and two splice pipes.
    # The separate /proc total above is sampled before the interface and
    # descriptor census. It can include an unrelated short-lived descriptor.
    inventory = events["descriptors"]
    need(len(inventory) == len(points) - 1, "long stream inventories")
    base = inventory[0]["kinds"]
    for point, item in zip(points[1:], inventory):
        n = point["tcp"]
        need(item["phase"] == point["phase"] and item["seq"] == point["seq"] + 2 and
             records[point["seq"]]["event"] == "interface" and
             item["pairs"] == 2 * n and item["total"] == sum(item["kinds"].values()) == before + 6 * n and
             item["kinds"] == dict(base, pipe=base["pipe"] + 4 * n, socket=base["socket"] + 2 * n),
             "long stream descriptor ownership")
    need(points[1]["go"]["goroutines"] == points[-1]["go"]["goroutines"], "long stream Go workers")
    return {"seconds": bulk["elapsedSec"], "held": 8, "currentAtRelease": 34, "fdAfterClose": end,
            "applies": 8, "verifiedDownloads": 4}


def check_soak():
    directory = REPORTS / "soak"
    report = read(directory / "report.json")
    result = read(directory / "result.json")
    need(report["result"] == result["result"] == "PASS" and
         report["sha256"] == result["sha256"] == CORES["full/linux-amd64"], "soak identity")
    need(not result["pilot"] and len(result["exits"]) == 1, "soak process count")
    counts = Counter()
    transferred = 0
    start = end = pending = previous = lists = None
    ticks, phases = Counter(), Counter()
    max_gap = quiet = cycle_bytes = cycle_ticks = 0
    chunks = {"tcp-47": 8, "tcp-75": 32, "tcp-132": 528}
    last_time = 0
    with (directory / "events.jsonl").open(encoding="utf-8") as stream:
        for i, line in enumerate(stream, 1):
            item = decode(line)
            event = item["event"]
            need(item["seq"] == i and item["elapsed"] >= last_time and end is None, f"soak event {i}")
            last_time = item["elapsed"]
            if i == 1:
                need(event == "lists", "soak initial lists")
                first = datetime.fromisoformat(item["utc"])
            need(item["revision"] == counts["apply"], (i, "soak revision"))
            counts[event] += 1
            if pending is not None:
                need(event == "connect" and item["actual"] == pending, f"first flow at {i}")
                pending = None
            if event == "lists":
                hashes = item["sha256"]
                need(len(hashes) == len(set(hashes)) == 9 and all(HEX.fullmatch(h) for h in hashes),
                     "soak lists")
                if lists is not None:
                    changed = [k for k, (a, b) in enumerate(zip(lists, hashes)) if a != b]
                    need(changed == [item["updated"]] == [item["cycle"] % 9], "soak list replacement")
                lists = hashes
            elif event == "start":
                need(i == 2 and start is None and item["sha256"] == report["sha256"] and
                     item["harness"] == "a6ee2b9cc88b2f3d80d58b71306bc339cd3f3a096ea6590dedcd1570e4cfc654" and
                     item["limit"] == 192 << 20 and item["version"]["build"] == BUILD, "soak start")
                start = item
            elif event == "sample":
                need(start and item["started"] == start["started"] and item["pid"] == start["pid"], "soak restart")
                need(item["active"] == f"r{item['revision']}", "soak active")
                phase = item["phase"]
                phases[phase] += 1
                if phase in chunks:
                    cycle_ticks += 1
                    cycle_bytes += chunks[phase] * 32768 // 4
                if previous:
                    delta = item["elapsed"] - previous["elapsed"]
                    max_gap = max(max_gap, delta)
                    if previous["phase"] == "quiet":
                        quiet += delta
                previous = item
                events = item["cgroup"]["events"]
                need(events["oom"] == events["oom_kill"] == 0, "cgroup")
                if item["phase"] in ("idle", "quiet", "released", "final"):
                    need(item["old"] == item["tcp"] == item["udp"] == 0 and no_retired(item["go"]), i)
            elif event == "apply":
                n = counts[event]
                need(item["result"] == "applied" and item["to"] == n and item["active"] == f"r{n}"
                     and item["generation"] == n + 1, i)
                pending = "AB"[n % 2]
            elif event == "connect":
                need(item["receiver"] == [item["actual"]] == [item["expected"]], i)
            elif event == "outage-recovered":
                need(item["cycle"] == counts[event] and item["exit"] == "AB"[item["revision"] % 2],
                     "soak recovery")
            elif event == "cohorts":
                need(item["cycle"] == counts[event] and item["ticks"] == cycle_ticks <= 18 and
                     item["bytesEach"] == cycle_bytes and
                     item["digests"] == [item["expected"]] * 4 and
                     item["expected"] == soak_digest(cycle_bytes), "soak downloads")
                ticks[str(cycle_ticks)] += 1
                transferred += cycle_bytes * 4
                cycle_bytes = cycle_ticks = 0
            elif event == "exit":
                need(start and item["pid"] == start["pid"] and item["exit"] == 0, "soak exit")
                end = item
            else:
                raise ValueError(f"unexpected soak event {event}")
    need(pending is None and end and counts == report["counts"] and
         counts["apply"] == report["changes"] == report["firstFlows"] > 0 and
         counts["cohorts"] == counts["outage-recovered"] == result["cycles"] > 0, "soak totals")
    need(transferred == report["verifiedBytes"] == result["totals"]["usefulBytes"] and
         report["elapsedSec"] == end["elapsedSec"] == result["exits"][0]["elapsedSec"], "soak duration")
    need(ticks == report["cyclesByTicks"] and ticks["18"] and counts["lists"] == result["cycles"] + 1
         and counts["connect"] == result["totals"]["tcp"] and counts["apply"] == result["totals"]["applied"]
         and counts["sample"] == report["samples"] and phases["retained"] == result["cycles"]
         and bool(phases["idle"]) and phases["startup"] == phases["final"] == 1, "soak workload")
    need(previous["phase"] == report["lastPhase"] == "final" and previous["utc"] == report["last"] and
         report["started"] == start["utc"] and report["pid"] == start["pid"] and
         previous["totals"] == result["totals"] == report["totals"] and max_gap == report["maxGapSec"]
         and abs(quiet - report["quietSec"]) < 1e-4, "soak samples")
    # The process runs from after the initial list write until just before
    # stop. A separate wall clock includes the time to stop the process.
    stamp = datetime.fromisoformat(end["utc"])
    need(result["exits"][0] == {k: end[k] for k in ("pid", "exit", "elapsedSec", "wallSec")} and
         previous["elapsed"] - start["elapsed"] - .001 <= end["elapsedSec"] <= end["elapsed"] and
         (stamp - datetime.fromisoformat(start["utc"])).total_seconds() - .002 <= end["wallSec"]
         <= (stamp - first).total_seconds() + .002 and report["wallSec"] == end["wallSec"], "soak clocks")
    reached = end["elapsedSec"] >= 86400
    need(report["timeGoal"] == result["timeGoal"] == reached, "24 h criterion")
    return {"elapsedSec": end["elapsedSec"], "wallSec": end["wallSec"], "timeGoal": reached,
            "quietSec": round(quiet, 3), "cycles": counts["cohorts"],
            "changes": counts["apply"], "verifiedBytes": transferred}


def main():
    indexed = check_index()
    check_matrix()
    sources = check_sources()
    check_rebuild()
    packages = check_openwrt(sources)
    check_shell_tests(sources)
    check_windows()
    tests = check_suites()
    compat = check_compat()
    check_sessions()
    check_changes()
    guests = check_guests(packages)
    scheduled = check_scheduled_stop(packages, sources)
    active_dns = check_active_dns(packages)
    if EXP6:
        extras = {
            "udpTiming": check_udp_history(),
            "operationReceipts": check_reconcile_receipts(),
            "dnsFixture": {"original": ["FAIL", "PASS", "PASS", "PASS"],
                           "testPatch": "validation/dns-port/ports.patch", "withPatch": ["PASS"] * 4},
            "wanRepeat": check_wan_recovery(packages, repeat=True),
            "coreOnlyUpgrade": check_matched_update(packages),
            "recoveryOrder": check_recovery_order(packages),
        }
    else:
        extras = {
            "mipsleDns": check_mipsle_dns(),
            "interruptedWan": check_pending_wan(),
            "fallbackPressure": {
                "guest": "OpenWrt 25.12.6 ARM64 full, 192 MiB, QEMU TCG",
                "emulatorCPUPercent": [None, 40, None], "attempts": check_fallback_pressure(packages),
                "previousClientTimeouts": check_legacy_timeouts(),
            },
        }
    console = check_console()
    check_stop_pressure(packages)
    check_windows_stops()
    trials = check_pairs()
    changes = check_retention("retention", CORES)
    reference_changes = check_retention("reference-retention", REFERENCE)
    long_streams = {"A": check_long_streams("a", REFERENCE), "B": check_long_streams("b", CORES)}
    soak = check_soak()
    vm = read(REPORTS / "windows-vm.json")
    need(vm["result"] == "BLOCKED" and not vm["designated"], "dedicated Windows guest")
    return {
        "offlineVerification": "PASS",
        "build": BUILD,
        "indexedFiles": indexed,
        "cores": len(CORES),
        "openwrtPackages": len(packages),
        "clientChecks": {"windowsSource": 44, "windowsASAR": 44, "pipe": 50,
                         "luci24": 32, "luci25": 32, "openwrtRestart": 74, "openwrtSystem": 22,
                         "openwrtDns": {"apk": 8, "opkg": 8}, "activeDns": active_dns,
                         "openwrtResidual": {"apk": 44, "opkg": 44}},
        "windows": {
            "portableExtraction": "PASS", "unpackedASAR": "PASS",
            "proxySettingsMockWithLiveHTTP": "PASS",
            "portableUAC": vm["result"], "WinINet": vm["result"], "Wintun": vm["result"],
            "adapterChange": vm["result"], "systemRollback": vm["result"],
            "sleepResume": "NOT_RUN",
        },
        "testCasesIncludingSkips": tests,
        "liveDohSkipped": 2,
        "clientLaunches": {"parallel": "FAIL", "isolated": ["PASS"] * 3, "current": "PASS"},
        "compatibility": compat,
        "guests": guests,
        **extras,
        "scheduledStop": scheduled,
        "pendingDns": check_pending_dns(packages),
        "priorWanRecovery": check_wan_recovery(packages, previous=True),
        "wanRecovery": check_wan_recovery(packages),
        "luciBoots": console,
        "policyChecks": guests,
        "pairedTrialsIncludingWarmup": trials,
        "changes": changes,
        "referenceChanges": reference_changes,
        "longStreams": long_streams,
        "continuous": soak,
        "continuous24h": "PASS" if soak["timeGoal"] else "VALIDATION_PENDING",
        "activeHardwareComparison": {"AX3000T": "NOT_RUN", "mipsel_24kc": "NOT_RUN"},
        "scope": "Integrity and recorded lab results only. No live tests or release approval.",
    }


if __name__ == "__main__":
    try:
        summary = main()
    except Exception as error:
        print("FAIL", type(error).__name__, str(error), file=sys.stderr)
        sys.exit(1)
    print(json.dumps(summary, indent=2))
