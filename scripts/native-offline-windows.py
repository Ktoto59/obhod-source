#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pin local build inputs for a Windows x64 rebuild without a populated npm cache.

Only package-lock tarballs, checked builder tools, Electron and the approved
legacy runtime are inputs. No user npm settings or cache indexes are copied.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile


# Pinned in app-builder-lib 26.15.3 toolsets/{7zip,windows}.js.
TOOLS = {
    "7zip-win-x64.tar.gz": "be071f15bd6da2f78fe81c6ddef2009b0c4d8a51f36b780cb806c7e6df95e1b3",
    "nsis-3.0.4.1.7z": "9877df902530f96357d13a7a31ae2b9df67f48b11ffc9a1700a7c961574ec5fa",
    "nsis-resources-3.4.1.7z": "593a9a92ef958321293ac6a2ee61e64bf1bd543142a5bd6b3d310709cc924103",
}
ELECTRON = "electron-v39.8.10-win32-x64.zip"
RUNTIME = "00302b3785ee7f3f896df4d027707543202d082300e60719a51b21f5fc9a5917"
CLIENT = "obhod-clients-0.2.0-experimental"


def sha(path, algo="sha256"):
    with path.open("rb") as f:
        return hashlib.file_digest(f, algo).hexdigest()


def check(valid, message):
    if not valid:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2)+"\n", encoding="utf-8", newline="\n")


def verify_copy(src, dest, digest, algo="sha256"):
    check(not src.is_symlink() and sha(src, algo) == digest, "input mismatch "+src.name)
    if not dest.exists():
        shutil.copyfile(src, dest)
    check(sha(dest, algo) == digest, "output mismatch "+dest.name)


def match_one(directory, name):
    paths = list(directory.rglob(name))
    check(len(paths) == 1, "expected exactly one copy of "+name)
    return paths[0]


def entries(lock):
    check(lock["lockfileVersion"] == 3, "unexpected npm format")
    for name, entry in lock["packages"].items():
        if not name:
            continue
        check(entry["resolved"].startswith("https://registry.npmjs.org/"), "unexpected npm location")
        algo, data = entry["integrity"].split("-", 1)
        check(algo == "sha512", "unexpected integrity algorithm")
        digest = base64.b64decode(data, validate=True).hex()
        check(len(digest) == 128, "incomplete sha512")
        yield name, entry, digest


def collect(args):
    source, out = args.source.resolve(), args.output.resolve()
    lock = source/"package-lock.json"
    out.mkdir(exist_ok=False, parents=True)
    (out/"npm").mkdir()
    omitted = []
    count = 0
    for name, entry, digest in entries(read(lock)):
        # The offline install only needs the Windows x64 dependency graph.
        src = args.npm_cache/"_cacache/content-v2/sha512"/digest[:2]/digest[2:4]/digest[4:]
        if not src.exists():
            check(entry.get("optional") and not (source/name/"package.json").exists(),
                  "missing a Windows dependency "+name)
            omitted.append(name)
            continue
        verify_copy(src, out/"npm"/(digest+".tgz"), digest, "sha512")
        count += 1
    local = Path(os.environ["LOCALAPPDATA"])
    tools = local/"electron-builder/Cache/downloads"
    for tool, digest in TOOLS.items():
        verify_copy(match_one(tools, tool), out/tool, digest)
    checksum = read(source/"node_modules/electron/checksums.json")[ELECTRON]
    verify_copy(match_one(local/"electron/Cache", ELECTRON), out/ELECTRON, checksum)
    verify_copy(args.legacy, out/"sing-box.exe", RUNTIME)
    info = dict(target="win32-x64", packageLock=sha(lock), entries=count, skippedOptional=omitted,
                files={p.relative_to(out).as_posix(): sha(p) for p in sorted(out.rglob("*")) if p.is_file()})
    save(out/"inputs.json", info)
    print("entries", count, "optional not installed", len(omitted), "inputs", len(info["files"]))


def unpack(src, root):
    root.mkdir()
    with tarfile.open(src, "r:gz") as archive:
        for item in archive:
            parts = PurePosixPath(item.name)
            check(not parts.is_absolute() and ".." not in parts.parts and "\\" not in item.name and ":" not in item.name,
                  "unexpected input member")
            if item.isdir():
                continue
            check(item.isfile() and not item.islnk() and not item.issym(), "unexpected input type")
            path = root.joinpath(*parts.parts)
            check(path.resolve().is_relative_to(root.resolve()), "invalid path")
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(item) as f, path.open("xb") as dest:
                shutil.copyfileobj(f, dest)


def rebuild(args):
    base, out = args.inputs.resolve(), args.output.resolve()
    data = read(base/"inputs.json")
    files = {p.relative_to(base).as_posix(): sha(p) for p in sorted(base.rglob("*"))
             if p.is_file() and p != base/"inputs.json"}
    check(files == data["files"] and all(files[name] == value for name, value in TOOLS.items()),
          "offline inputs changed")
    out.mkdir(exist_ok=False, parents=True)
    unpack(args.clients, out/"src")
    source = out/"src"/CLIENT
    expected = {}
    for line in (source/"CLIENT-SHA256SUMS").read_text(encoding="utf-8").splitlines():
        value, name = line.split("  ", 1)
        expected[name] = value
    check(expected == {p.relative_to(source).as_posix(): sha(p) for p in sorted(source.rglob("*"))
                       if p.is_file() and p.name != "CLIENT-SHA256SUMS"}, "client source differs")
    manifest = source/"package-lock.json"
    check(sha(manifest) == data["packageLock"], "package lock differs")
    original = manifest.read_bytes()
    lock = json.loads(original)
    count = 0
    for name, entry, digest in entries(lock):
        tgz = base/"npm"/(digest+".tgz")
        if tgz.exists():
            check(sha(tgz, "sha512") == digest, "npm archive differs "+name)
            entry["resolved"] = tgz.as_uri()
            count += 1
        else:
            check(entry.get("optional") and name in data["skippedOptional"], "unresolved input "+name)
    check(count == data["entries"], "incomplete dependency set")
    modules = source/"node_modules"
    check(not modules.exists(), "destination must be clean")
    cache = out/"npm-cache"
    builder = out/"builder-cache"
    cache.mkdir()
    builder.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.lower().startswith(("npm_", "electron_", "obhod_"))}
    for config in ("globalconfig", "userconfig"):
        path = out/(config+".npmrc")
        path.touch(exist_ok=False)
        env["npm_config_"+config] = str(path)
    env.update(npm_config_cache=str(cache), npm_config_offline="true", npm_config_audit="false",
               npm_config_fund="false", npm_config_update_notifier="false", ELECTRON_BUILDER_CACHE=str(builder),
               ELECTRON_SKIP_BINARY_DOWNLOAD="1", CSC_IDENTITY_AUTO_DISCOVERY="false", SOURCE_DATE_EPOCH="1704067200",
               HTTP_PROXY="http://127.0.0.1:1", HTTPS_PROXY="http://127.0.0.1:1", NO_PROXY="localhost,127.0.0.1",
               ELECTRON_BUILDER_BINARIES_MIRROR="http://127.0.0.1:1/")
    npm = shutil.which("npm.cmd")
    check(npm is not None and not any(cache.iterdir()) and not any(builder.iterdir()), "need an empty cache and npm")
    info = dict(result="FAIL", inputs=sha(base/"inputs.json"), source=sha(args.clients), platform=platform.platform(),
                emptyCaches=True, installedSources=count, node=subprocess.check_output(["node", "-v"], env=env).decode().strip(),
                npm=subprocess.check_output([npm, "-v"], env=env).decode().strip())
    save(out/"result.json", info)
    try:
        manifest.write_text(json.dumps(lock), encoding="utf-8")
        subprocess.run([npm, "ci", "--offline", "--no-audit", "--no-fund", "--ignore-scripts"],
                       check=True, env=env, cwd=source, timeout=600)
    finally:
        manifest.write_bytes(original)
    check(sha(manifest) == data["packageLock"], "manifest changed")
    check(not any((source/name/"package.json").exists() for name in data["skippedOptional"]),
          "unexpected optional packages")
    for name in ("app-builder-lib/out/toolsets/7zip.js", "app-builder-lib/out/toolsets/windows.js"):
        contents = (modules/name).read_text(encoding="utf-8")
        for key, digest in TOOLS.items():
            if ("7zip" in name) == ("7zip" in key):
                check(digest in contents, "builder inputs disagree "+key)
    electron = modules/"electron"
    check(read(electron/"checksums.json")[ELECTRON] == files[ELECTRON], "Electron differs")
    with zipfile.ZipFile(base/ELECTRON) as z:
        check(z.testzip() is None, "incomplete Electron ZIP")
        z.extractall(electron/"dist")
    (electron/"path.txt").write_bytes(b"electron.exe")
    tools = out/"vendor"
    unpack(base/"7zip-win-x64.tar.gz", tools)
    seven = tools/"7zip/bin/7za.exe"
    for name, key in [("nsis-3.0.4.1", "ELECTRON_BUILDER_NSIS_DIR"),
                      ("nsis-resources-3.4.1", "ELECTRON_BUILDER_NSIS_RESOURCES_DIR")]:
        subprocess.run([seven, "x", base/(name+".7z"), "-y", "-bd", "-o"+str(tools/name)],
                       check=True, timeout=120, stdout=subprocess.DEVNULL)
        env[key] = str(tools/name)
    env["ELECTRON_BUILDER_7ZIP_PATH"] = str(seven)
    runtime = source/"windows/runtime"
    runtime.mkdir(exist_ok=True, parents=True)
    verify_copy(base/"sing-box.exe", runtime/"sing-box.exe", RUNTIME)
    packages = out/"packages"
    shutil.copytree(args.notices, packages/"notices")
    for target in ("portable", "verify"):
        subprocess.run(["node", "scripts/native-windows-package.js", args.matrix.resolve(), packages, target],
                       check=True, timeout=1200, cwd=source, env=env)
    directory = packages/"windows"
    exe, = directory.glob("Obhod-*-amd64.exe")
    info.update(result="PASS", portable=sha(exe), asar=sha(directory/"win-unpacked/resources/app.asar"),
                restoredLock=sha(manifest), tools=TOOLS)
    save(out/"result.json", info)
    print(json.dumps(info))


if __name__ == "__main__":
    if os.name != "nt" or sys.version_info < (3, 11):
        raise SystemExit("Use Python 3.11+ on Windows x64")
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(required=True)
    c = commands.add_parser("collect")
    c.add_argument("--source", type=Path, required=True)
    c.add_argument("--npm-cache", type=Path, required=True)
    c.add_argument("--legacy", type=Path, required=True)
    c.set_defaults(action=collect)
    b = commands.add_parser("rebuild")
    b.add_argument("--inputs", type=Path, required=True)
    b.add_argument("--matrix", type=Path, required=True)
    b.add_argument("--notices", type=Path, required=True)
    b.add_argument("--clients", type=Path, required=True)
    b.set_defaults(action=rebuild)
    for sub in (c, b):
        sub.add_argument("--output", type=Path, required=True)
    options = p.parse_args()
    options.action(options)
