#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read an electron-builder portable payload without starting the installer."""
import argparse
import binascii
import hashlib
import json
import mmap
from pathlib import Path
import struct
import subprocess
import tempfile
from zipfile import crc32


def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def payload(exe, destination):
    with exe.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        nsis = data.find(b"NullsoftInst")
        assert nsis > 0 and data[:2] == b"MZ"
        offsets = []
        pos = nsis
        while (pos := data.find(bytes.fromhex("377abcaf271c"), pos + 1)) != -1:
            if pos+32 > len(data):
                continue
            checksum, off, size, header = struct.unpack_from("<IQQI", data, pos+8)
            if checksum != crc32(data[pos+12:pos+32]):
                continue
            start = pos+32+off
            if start+size <= len(data) and header == binascii.crc32(data[start:start+size]):
                offsets.append((pos, start+size))
        assert len(offsets) == 1, offsets
        pos,end = offsets[0]
        destination.write_bytes(data[pos:end])
        return dict(offset=pos, size=end-pos, tail=len(data)-end, payload=sha(destination))


def hashes(root):
    return {path.relative_to(root).as_posix():sha(path) for path in sorted(root.rglob("*")) if path.is_file()}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("seven", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    if not __debug__ or args.output.exists():
        raise SystemExit("Enable assertions and use a new result")
    exe, = args.folder.glob("Obhod-*-amd64.exe")
    report = dict(result="FAIL", installer=sha(exe), extractor=sha(args.seven))
    try:
        with tempfile.TemporaryDirectory() as tmp:
            archive, unpack = Path(tmp)/"payload.7z", Path(tmp)/"contents"
            report.update(payload(exe,archive))
            subprocess.run([args.seven.resolve(),"x",archive,"-o"+str(unpack),"-bd","-y"],
                           check=True, timeout=180, stdout=subprocess.DEVNULL)
            actual = hashes(unpack)
            original = hashes(args.folder/"win-unpacked")
            assert original and actual == original, sorted(k for k in original.keys() | actual.keys()
                                                          if original.get(k) != actual.get(k))[:10]
            report.update(files=actual, count=len(actual), result="PASS")
    finally:
        args.output.write_text(json.dumps(report,indent=2)+"\n")
    print(report["result"], report["count"], report["payload"])
