#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reconcile the names, units and skip state of the same suites on two revisions."""
from pathlib import Path
import argparse
import json
import re


def go_cases(path):
    pending = []
    result = {}
    for row in path.read_text(encoding="utf-8-sig").splitlines():
        stage = re.match(r"^--- (PASS|FAIL|SKIP): ([^ ]+)", row)
        if stage:
            pending.append(stage.groups())
        if row.startswith("ok \t") or row.startswith("ok  \t"):
            package = row.split()[1].split("/")[-1]
        elif row == "PASS" and path.parent.name.startswith("windows"):
            package = path.stem
        else:
            continue
        for status, name in pending:
            key = f"{package}.{name}"
            assert key not in result and status == "PASS", (path, key, status)
            result[key] = status
        pending.clear()
    assert result and not pending, path
    return result


def clients(path):
    text = path.read_text(encoding="utf-8-sig")
    rows = {}
    for row in text.splitlines():
        m = re.match(r"^\s*([✔✖﹣]) (.+) \([\d.]+ms\)(.*)$", row)
        if m:
            ok, name, extra = m.groups()
            assert name not in rows and ok != "✖"
            rows[name] = "SKIP" if "# SKIP" in extra else "PASS"
    for status in ("pass","skipped","fail","cancelled","tests"):
        n = int(re.search("ℹ "+status+r" (\d+)", text)[1])
        assert n == dict(tests=len(rows), skipped=list(rows.values()).count("SKIP"),
                         pass_=list(rows.values()).count("PASS")).get("pass_" if status=="pass" else status,0), (path,status,n,len(rows))
    return rows


def cases(base):
    result = {}
    for profile in ("minimal","full","race"):
        result["linux-"+profile] = go_cases(base/"linux"/(profile+".log"))
        win = "windows" if profile=="full" else "windows-"+profile
        subsuites = {}
        for path in sorted((base/win).glob("*.log")):
            subsuites.update(go_cases(path))
        assert subsuites
        result[win] = subsuites
    result["client"] = clients(base/"npm.log")
    return result


def compare(old,new):
    data = dict(result="PASS", suites={})
    for suite, a in old.items():
        b = new[suite]
        assert all(b.get(name)==state for name,state in a.items()), (suite, set(a)-set(b))
        assert not any(b[n]=="SKIP" for n in b.keys()-a.keys())
        data["suites"][suite] = dict(original=len(a), candidate=len(b), removed=[], changed=[],
            retained=sorted(a), added=sorted(b.keys()-a.keys()), skipped=sorted(k for k,v in b.items() if v=="SKIP"))
        print(suite, len(a), len(b), len(b)-len(a), data["suites"][suite]["skipped"])
    return data


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before",type=Path)
    p.add_argument("after",type=Path)
    p.add_argument("output",type=Path)
    a = p.parse_args()
    if not __debug__:
        raise SystemExit("Python assertions required")
    result = compare(cases(a.before),cases(a.after))
    a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
