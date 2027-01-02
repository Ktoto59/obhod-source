#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the installed files of the IPK and APK pairs with the release inputs."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile


ARCH = {"x86_64": "amd64", "aarch64_generic": "arm64", "aarch64_cortex-a53": "arm64",
        "mipsel_24kc": "mipsle"}
INCLUDE = "usr/share/nftables.d/ruleset-post/20-obhod-native.nft"


def digest(data):
    return sha256(data).hexdigest()


def payload(raw, mode):
    return dict(sha256=digest(raw), size=len(raw), mode=oct(mode))


def unpack(raw):
    files, dirs = {}, {}
    with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as tar:
        for item in tar:
            name = PurePosixPath(item.name).as_posix()
            assert not name.startswith("/") and ".." not in name.split("/")
            assert name not in files and name not in dirs and not (item.uid or item.gid)
            if item.isdir():
                dirs[name] = item.mode
            else:
                assert item.isfile()
                files[name] = (tar.extractfile(item).read(), item.mode)
    return files, dirs


def ipk(raw, name):
    outer, _ = unpack(raw)
    assert sorted(outer) == ["control.tar.gz", "data.tar.gz", "debian-binary"]
    assert outer["debian-binary"][0] == b"2.0\n"
    control, _ = unpack(outer["control.tar.gz"][0])
    meta = dict(line.split(": ", 1) for line in control["control"][0].decode().splitlines())
    assert meta["Package"] == name
    files, dirs = unpack(outer["data.tar.gz"][0])
    if name != "obhod-core-native":
        assert control["postinst"][1] == 0o755
    if name == "obhod":
        assert dirs["etc/obhod"] == 0o700 and control["prerm"][1] == 0o755
        assert control["conffiles"][0] == b"/etc/config/obhod\n"
    return meta, {n: payload(*v) for n, v in files.items()}


def apk(tool, package, name):
    dump = subprocess.check_output([tool, "--no-network", "adbdump", package], text=True)
    meta = dict(re.findall(r"^  (name|version|arch|license|installed-size): (.*)$", dump, re.M))
    assert meta["name"] == name
    if name != "obhod-core-native":
        assert "  post-install: |" in dump and "  post-upgrade: |" in dump
    if name == "obhod":
        assert "  pre-deinstall: |" in dump
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        subprocess.run([tool, "--no-network", "--allow-untrusted", "extract",
                        "--destination", root, package], check=True, stdout=subprocess.DEVNULL)
        items = list(root.rglob("*"))
        assert not any(p.is_symlink() for p in items)
        if name == "obhod":
            assert (root/"etc/obhod").stat().st_mode & 0o7777 == 0o700
        files = {p.relative_to(root).as_posix(): payload(p.read_bytes(), p.stat().st_mode & 0o7777)
                 for p in items if p.is_file()}
    return meta, files


def clients(folder):
    archive, = folder.glob("obhod-clients-*-source.tar.gz")
    result = {}
    with tarfile.open(archive, "r:gz") as tar:
        for item in tar:
            if not item.isfile():
                continue
            relative = item.name.split("/", 1)[1]
            if relative in ("LICENSE", "NOTICE") or relative.startswith("openwrt/"):
                result[relative] = tar.extractfile(item).read()
    return result


def expected(kit, name, row, sources):
    if name == "obhod-core-native":
        folder = kit/"matrix"/row["profile"]/("linux-"+ARCH[row["arch"]])
        info = {k: row[k] for k in ("profile", "arch", "build", "tags", "sha256")}
        assert info["tags"] == (folder/"tags.txt").read_text().strip()
        binfile = (folder/"obhod-core").read_bytes()
        assert digest(binfile) == info["sha256"]
        prefix = "usr/share/obhod-core-native/"
        result = {"usr/bin/obhod-core": payload(binfile, 0o755),
                  INCLUDE: payload(b'include "/var/run/obhod/fw4-native.nf[t]"\n', 0o644),
                  prefix+"build.json": payload((json.dumps(info, sort_keys=True)+"\n").encode(), 0o644)}
        for doc in ("COPYING", "NOTICE", "THIRD-PARTY.txt"):
            result[prefix+doc] = payload((kit/"packages/notices"/doc).read_bytes(), 0o644)
        return result
    roots = {"openwrt/obhod/files/": ""} if name == "obhod" else {
        "openwrt/luci-app-obhod/root/": "", "openwrt/luci-app-obhod/htdocs/": "www/"}
    result = {"usr/share/"+name+"/"+doc: payload(sources[doc], 0o644) for doc in ("LICENSE", "NOTICE")}
    for key, raw in sources.items():
        for root, prefix in roots.items():
            if key.startswith(root):
                dest = prefix+key[len(root):]
                mode = 0o755 if dest.startswith(("etc/init.d/", "usr/libexec/")) else 0o644
                if dest == "etc/config/obhod":
                    mode = 0o600
                result[dest] = payload(raw.replace(b"\r\n", b"\n"), mode)
    if name == "obhod":
        version = sources["openwrt/obhod/files/usr/share/obhod/version"].strip()
        result["usr/share/obhod/version"] = payload(version+b".15\n", 0o644)
    return result


def analyze(kit, tool, report):
    root = kit/"packages/openwrt"
    sources = clients(kit/"packages/clients")
    rows = json.loads((root/"packages.json").read_bytes())
    assert len(rows) == 20
    pairs = {}
    for row in rows:
        path = root/row["filename"]
        raw = path.read_bytes()
        assert digest(raw) == row["packageSHA256"] and len(raw) == row["bytes"]
        name = ("obhod-core-native" if row["profile"] != "client" else
                "luci-app-obhod" if path.name.startswith("luci-app-obhod") else "obhod")
        key = "/".join([name, row["profile"], row["arch"]])
        pair = pairs.setdefault(key, {})
        assert path.suffix not in pair
        pair[path.suffix] = row
    assert len(pairs) == 10
    for key, pair in sorted(pairs.items()):
        name, profile, arch = key.split("/")
        p, q = (pair[ext] for ext in (".ipk", ".apk"))
        assert p["release"] == "24.10" and q["release"] == "25.12"
        meta, opkg = ipk((root/p["filename"]).read_bytes(), name)
        adb, apkfiles = apk(tool, root/q["filename"], name)
        assert meta["Version"].replace("-", "-r") == adb["version"]
        assert meta["Architecture"] == arch and adb["arch"] == ("noarch" if arch == "all" else arch)
        assert meta["License"] == adb["license"] == ("Apache-2.0" if profile == "client" else "GPL-3.0-or-later")
        if name != "luci-app-obhod":
            required = "ucode-mod-socket" if profile == "client" else "kmod-tun"
            assert required in meta["Depends"].split(", ")
        want = expected(kit, name, p, sources)
        for which, actual in [("ipk", opkg), ("apk", apkfiles)]:
            diff = {file: (want.get(file), actual.get(file)) for file in want.keys() | actual.keys()
                    if want.get(file) != actual.get(file)}
            assert not diff, (key, which, list(diff.items())[:3])
        total = sum(v["size"] for v in want.values())
        assert total == int(adb["installed-size"])
        if profile != "client":
            assert p["installedBytes"] == q["installedBytes"] == total and p["sha256"] == q["sha256"]
        report["pairs"][key] = dict(versions=[meta["Version"], adb["version"]], installedBytes=total,
            files=want, packages={r["filename"]: r["packageSHA256"] for r in (p, q)})
        print(key, len(want), total)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("kit", type=Path)
    cli.add_argument("apk", type=Path)
    cli.add_argument("output", type=Path)
    a = cli.parse_args()
    if not __debug__ or a.output.exists():
        raise SystemExit("Use assertions and a new path")
    data = dict(result="FAIL", apk=digest(a.apk.read_bytes()), pairs={})
    try:
        analyze(a.kit, a.apk, data)
        data["result"] = "PASS"
    finally:
        a.output.write_text(json.dumps(data, indent=2, sort_keys=True)+"\n")
