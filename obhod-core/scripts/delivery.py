#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Create or verify SHA256SUMS for the complete local delivery, excluding build logs."""
import argparse
import hashlib
from pathlib import Path

SOURCE="obhod-core-0.2.0-experimental-source.tar.gz"
REQUIRED=(SOURCE,"clients/obhod-clients-0.2.0-experimental-source.tar.gz",
          "lab/SHA256SUMS","lab/GO-LICENSE","lab/LICENSE","lab/NOTICE",
          "lab/obhod-router-check-amd64","lab/obhod-router-check-arm64","lab/obhod-router-check-mipsle",
          "clients/openwrt.patch","clients/windows.patch","clients/client-changes.json",
          "notices/COPYING","notices/NOTICE","notices/modules.json","notices/WINTUN-LICENSE.txt",
          "notices/THIRD-PARTY.txt","windows/SHA256SUMS","windows/native-capabilities.json",
          "windows/native-proxy-capabilities.json","windows/win-unpacked/resources/runtime/obhod-core.exe",
          "windows/win-unpacked/resources/runtime/obhod-core-proxy.exe","windows/win-unpacked/resources/runtime/sing-box.exe",
          "openwrt/SHA256SUMS","openwrt/packages.json")


def manifest(folder):
    paths={SOURCE}
    for sub in ("notices","clients","openwrt","windows","lab"):
        for child in (folder/sub).rglob("*"):
            name=child.relative_to(folder).as_posix()
            if child.is_symlink() or not child.resolve().is_relative_to(folder) or any(c in name for c in "\r\n\\"):
                raise ValueError("Unsupported entry in package directory")
            if child.is_file() and name not in ("windows/builder-debug.yml","windows/builder-effective-config.yaml"):
                paths.add(name)
    if not all(name in paths for name in REQUIRED):
        raise ValueError("Incomplete delivery")
    if len(list((folder/"windows").glob("Obhod-*-amd64.exe")))!=1:
        raise ValueError("Expected a single portable application")
    if len(list((folder/"clients").glob("amnezia-box-*-source.zip")))!=1:
        raise ValueError("Missing legacy source archive")
    lines=[]
    for name in sorted(paths):
        h=hashlib.sha256()
        with (folder/name).open("rb") as stream:
            for block in iter(lambda:stream.read(1<<20),b""):
                h.update(block)
        lines.append(h.hexdigest()+"  "+name+"\n")
    return "".join(lines).encode("utf8")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("packages",type=Path)
    cli.add_argument("--write",action="store_true",help="write a new delivery manifest instead of verifying")
    args=cli.parse_args()
    root=args.packages.resolve(strict=True)
    dest=root/"SHA256SUMS"
    content=manifest(root)
    if args.write:
        if dest.is_symlink():
            raise ValueError("Unexpected destination")
        dest.write_bytes(content)
    elif dest.read_bytes()!=content:
        raise ValueError("Missing, changed or unexpected files")
    print("WROTE" if args.write else "PASS",len(content.splitlines()),"files",hashlib.sha256(content).hexdigest(),dest)
