#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the captured Go inputs on a private source copy. Linux lab only."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import socket
import subprocess
import tarfile
import tempfile

verify = runpy.run_path(str(Path(__file__).with_name("native-verify-kit.py")))
need, sha = verify["need"], verify["sha"]
TAGS = "with_utls,with_gvisor,with_quic,with_wireguard,with_awg"
PREFIX = "obhod-core-0.2.0-experimental/obhod-core/"
REPLAYS = {
    "e43213e39d6271d08506029b40f5f348972bf73754f303db764570de675b409f":
        ("0a8fc64192ab77c80b786d7b711bf6c868cf4e4a87ee8ec75c96099244e145e2", 756),
    "65c427635c548c5edc83a5db538b267fd197b1aaca1307b594fe0de0f38c32ba":
        ("a145c7fb6d19f62e99c7f514620fd11f75f84849ec150ae6cba749f9d5bf8dfe", 779),
    "d860e65ff7696299bf35c2c2752c58e400c11fc596197cb14c9e0d575a278ce4":
        ("30223d1834dc161a2caf84d26d8d077391048ba3cf379aa25d106b35e76e21dc", 801),
    "706958b4338e218b8518fbce1f9e342d36e22093cf16da0102a3726c6297c45a":
        ("8a1e52b95ea0c97c9281f7ecf81d8a3bfcbe46c109bd2ee74b1296464bd991a2", 832),
}


def copy_source(archive, root, expected):
    need(sha(archive) == expected and expected in REPLAYS, "wrong source revision")
    with tarfile.open(archive, mode="r|gz") as tar:
        for member in tar:
            if not member.name.startswith(PREFIX) or member.isdir():
                continue
            name = PurePosixPath(member.name.removeprefix(PREFIX))
            need(member.isfile() and not name.is_absolute() and ".." not in name.parts, "bad source path")
            file = root / name
            file.parent.mkdir(exist_ok=True, parents=True)
            with file.open("xb") as dst:
                dst.write(tar.extractfile(member).read())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("inputs", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    need(os.uname().sysname == "Linux" and [name for _, name in socket.if_nameindex()] == ["lo"],
         "use a private Linux netns")
    source_hash = sha(args.archive)
    need(source_hash in REPLAYS, "wrong source revision")
    corpus_hash, count = REPLAYS[source_hash]
    data = verify["check_corpus"](args.inputs, expected_hash=corpus_hash, expected_count=count)
    args.output.mkdir()
    expected = {(pkg, test + "/" + name) for pkg, test, name in data}
    packages = sorted({"./internal/" + pkg for pkg, _, _ in data})
    with tempfile.TemporaryDirectory(prefix="native-replay-") as tmp:
        source = Path(tmp)
        copy_source(args.archive, source, source_hash)
        for (pkg, test, name), raw in data.items():
            folder = source / "internal" / pkg / "testdata" / "fuzz" / test
            folder.mkdir(exist_ok=True, parents=True)
            with (folder / name).open("xb") as dst:
                dst.write(raw)
        env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOPROXY="off",
                   GOWORK="off", GOFLAGS="", GOENV="off")
        log = args.output / "test.jsonl"
        with log.open("xb") as out:
            subprocess.run(["go", "test", "-json", "-tags", TAGS, "-count=1",
                            "-run", "^Fuzz", *packages], cwd=source, env=env, check=True,
                           timeout=420, stdout=out)
    runs, passed = Counter(), Counter()
    for line in log.read_bytes().splitlines():
        row = json.loads(line)
        need(row["Action"] not in ("skip", "fail"), "missed or failed test")
        key = (row["Package"].rsplit("/", 1)[-1], row.get("Test"))
        if key in expected:
            if row["Action"] == "run":
                runs[key] += 1
            if row["Action"] == "pass":
                passed[key] += 1
    need(runs == passed == dict.fromkeys(expected, 1), "incomplete corpus replay")
    results = dict(result="PASS", source=source_hash, log=sha(log), tags=TAGS,
                   total=len(expected), perTest=Counter(test.split("/")[0] for _, test in expected))
    (args.output / "summary.json").write_text(json.dumps(results, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    main()
