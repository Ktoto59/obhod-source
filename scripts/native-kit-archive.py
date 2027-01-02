#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Make a single transport archive from an already sealed experimental kit."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

VERIFIER = Path(__file__).with_name("native-verify-kit.py")
RULES = runpy.run_path(str(VERIFIER))
EVIDENCE = runpy.run_path(str(VERIFIER.with_name("native-kit-evidence.py")))


def check(condition, name):
    if not condition:
        raise ValueError(name)


def digest(stream):
    h = sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(chunk)
    return h.hexdigest()


def manifest(folder, exp6=False):
    names = RULES["inventory"](folder)
    index = (folder / "SHA256SUMS").read_bytes()
    entries = RULES["parse_sums"](index.decode().splitlines(), folder)
    entries["SHA256SUMS"] = sha256(index).hexdigest()
    template = EVIDENCE["verifier_template"](exp6)
    entry = (folder / "verify.py").read_bytes()
    check(entry == template.replace("@INDEX@", entries["SHA256SUMS"]).encode(), "unexpected verifier")
    entries["verify.py"] = sha256(entry).hexdigest()
    check(set(entries) == names, "file set changed")
    # The entry point was checked against this checkout's own verifier.
    report = subprocess.check_output([sys.executable, "-I", "-B", "-X", "utf8", str(folder / "verify.py")])
    result = json.loads(report)
    expected = "0.2.0-exp.6" if exp6 else RULES["BUILD"]
    check(result["offlineVerification"] == "PASS" and result["build"] == expected, "kit check")
    return entries


def mode(name):
    path = PurePosixPath(name)
    if name == "verify.py" or path.suffix == ".exe" or (
            path.parts[0] == "matrix" and path.name == "obhod-core"):
        return 0o755
    return 0o644


def write_archive(folder, target, entries):
    # Use a stable timestamp and explicit modes independent of NTFS/DrvFS.
    with tarfile.open(target, "x:", format=tarfile.PAX_FORMAT) as tar:
        for name in sorted(entries):
            info = tarfile.TarInfo(f"{folder.name}/{name}")
            info.mode = mode(name)
            with (folder / name).open("rb") as src:
                info.size = os.fstat(src.fileno()).st_size
                tar.addfile(info, src)


def inspect(target, entries, expected_folder):
    pending = set(entries)
    with tarfile.open(target, "r|") as tar:
        for item in tar:
            prefix, name = item.name.split("/", 1)
            check(prefix == expected_folder and name in pending and item.isfile() and item.mode == mode(name)
                  and item.uid == item.gid == item.mtime == 0, item.name)
            with tar.extractfile(item) as src:
                check(digest(src) == entries[name], name)
            pending.remove(name)
    check(not pending, sorted(pending))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    args = parser.parse_args()
    folder = args.kit.resolve(strict=True)
    check(folder.name in ("Obhod-Native-" + RULES["BUILD"], "Obhod-Native-0.2.0-exp.6"),
          "expected a supported experimental kit name")
    destination = folder.with_name(folder.name + ".tar")
    if destination.exists():
        raise FileExistsError(destination)
    entries = manifest(folder, exp6=folder.name == "Obhod-Native-0.2.0-exp.6")
    with TemporaryDirectory(dir=folder.parent) as tmp:
        archive = Path(tmp) / "verified.tar"
        write_archive(folder, archive, entries)
        inspect(archive, entries, folder.name)
        with archive.open("rb") as stream:
            checksum = digest(stream)
        # Link only after a complete read-back. Never replace an existing result.
        os.link(archive, destination)
    print(json.dumps(dict(files=len(entries), name=destination.name, sha256=checksum,
                          size=destination.stat().st_size)))


if __name__ == "__main__":
    main()
