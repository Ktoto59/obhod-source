#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Make a source-only client archive and independent, reversible client patches.

The pre-edit ZIP must contain root-relative files of the actual working tree,
including pre-existing untracked client sources. Nothing is applied in place.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
NAME = "obhod-clients-0.2.0-experimental"
LEGACY_SHA = "3b38ce0abc2308cc0f1b489f452dab3956f9381aaabc351b8c3b89293fca6375"
NEW = {
    "windows": ["windows/src/main/"+name+".js" for name in (
        "backend-service","native-client","native-lists","native-profile","native-service"
    )] + ["scripts/native-windows-lab.js","scripts/native-asar-lab.js","scripts/native-windows-package.js","scripts/prepare-native-runtime.js",
          "scripts/check-windows-package.js","test/native-client.test.js","legal/native-runtime.json",
          "docs/images/windows-native-core.png","docs/native-core/INTEGRATION.md",
          "windows/release-notes/0.20.1.md"],
    "openwrt": ["openwrt/obhod/files/usr/libexec/obhod/"+name for name in ("native","run-native")] +
               ["openwrt/obhod/files/usr/libexec/obhod/native-package.sh",
                "openwrt/obhod/files/usr/share/obhod/native-packages.tsv",
                "scripts/test-openwrt-native-choice.py", "openwrt/release-notes/openwrt-0.1.23.md",
                "scripts/native-packages.py","scripts/native-luci-lab.js","scripts/native-luci-bridge.js",
                "scripts/test-openwrt-stop-order.py"],
}
COMMON = ["scripts/native-client-sources.py", "scripts/native-offline-windows.py",
          ".github/workflows/native-core.yml"]

def sha(data):
    return hashlib.sha256(data).hexdigest()

def inside(path):
    name=PurePosixPath(path)
    if name.is_absolute() or ".." in name.parts or "\\" in path or ":" in path or str(name)!=path:
        raise ValueError(path)
    return (path in ("LICENSE","NOTICE","README.md","THIRD_PARTY_NOTICES.md","package.json","package-lock.json",
                     ".gitignore",".gitattributes","windows/runtime/.gitkeep","docs/LICENSING.md") or
            path.startswith(("openwrt/","shared/","windows/src/","windows/docs/","windows/assets/",
                             "windows/build/","windows/README.md","legal/","LICENSES/","test/","scripts/")))

def write(root,name,data):
    file=root/name
    file.parent.mkdir(parents=True,exist_ok=True)
    file.write_bytes(data)

def mode(name):
    if name in NEW["openwrt"][:2] or name.endswith(".sh"):
        return 0o755
    if name.startswith(("openwrt/obhod/files/etc/init.d/","openwrt/obhod/files/usr/libexec/")) and "." not in Path(name).name:
        return 0o755
    return 0o644

def verify_patch(folder,tag,old,new,out):
    names=sorted(n for n in new if n not in old or old[n]!=new[n])
    if not names:
        raise ValueError("No client changes for "+tag)
    work=folder/tag
    for name in names:
        if name in old:
            write(work/"old",name,old[name])
        write(work/"new",name,new[name])
    git=["git","-c","core.autocrlf=false","-c","core.safecrlf=false"]
    diff=subprocess.run(git+["diff","--no-index","--binary","--no-renames","--","old","new"],
                        cwd=work,stdout=subprocess.PIPE)
    if diff.returncode!=1:
        raise ValueError("Failed to compare client sources")
    patch=re.sub(rb'(?m)^((?:diff --git |--- |\+\+\+ )[ab]/)(?:old|new)/',rb'\1',diff.stdout)
    patch=re.sub(rb'(?m)^(diff --git a/\S+ b/)(?:old|new)/',rb'\1',patch)
    for name in names:
        if name not in old and mode(name)==0o755:
            header=f"diff --git a/{name} b/{name}\nnew file mode ".encode()
            patch=patch.replace(header+b"100644",header+b"100755")
    for reverse,expected in ((False,new),(True,old)):
        args=git+["apply","--whitespace=nowarn"]+(["-R"] if reverse else [])
        for flags in (["--check"],[]):
            subprocess.run(args+flags+["-"],input=patch,cwd=work/"old",check=True)
        for name in names:
            path=work/"old"/name
            data=path.read_bytes() if path.exists() else None
            if data!=expected.get(name):
                raise ValueError("Patch mismatch "+name)
    write(out,tag+".patch",patch)
    print("PASS",tag,"git apply and reverse",len(names),"files")
    return {name:{"before":sha(old[name]) if name in old else None,"after":sha(new[name])} for name in names}

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--before",type=Path,required=True)
    cli.add_argument("--output",type=Path,required=True)
    cli.add_argument("--legacy",type=Path,help="Also copy the verified original Windows backend source archive")
    args=cli.parse_args()
    out=args.output.resolve()
    with zipfile.ZipFile(args.before) as base:
        old={n:base.read(n) for n in base.namelist() if not n.endswith("/") and inside(n)}
    if "package.json" not in old or "openwrt/obhod/files/etc/init.d/obhod" not in old:
        raise ValueError("Expected the initial client snapshot")
    files=old.copy()
    index={}
    with tempfile.TemporaryDirectory() as tmp:
        for tag,added in NEW.items():
            group=[n for n in old if n.startswith(tag+"/") or
                   tag=="windows" and n in ("package.json","package-lock.json","scripts/publish-release.ps1","test/windows-core-selection.test.js",
                                           "test/proxy-integration.test.js","test/failover-dns-runtime.test.js",
                                           "test/sing-box-service.test.js") or
                   tag=="openwrt" and n in ("scripts/build-openwrt-packages.py","scripts/check-openwrt-ui.js","scripts/test-openwrt-restart.py","scripts/test-openwrt-system.py",
                                            "scripts/test-openwrt-audit.py","scripts/test-openwrt-residual.py",
                                            "scripts/test-openwrt-dns-filter.py",
                                            "test/openwrt-fakeip-runtime.test.js","test/openwrt-ip-runtime.test.js",
                                            "test/openwrt-routing-runtime.test.js")]
            current={n:(ROOT/n).read_bytes() for n in group+added}
            index[tag]=verify_patch(Path(tmp),tag,old,current,out)
            files.update(current)
    for name in COMMON:
        files[name]=(ROOT/name).read_bytes()
    for name in ("README.md","THIRD_PARTY_NOTICES.md","docs/LICENSING.md",".gitattributes"):
        files[name]=(ROOT/name).read_bytes()
    # The comparison snapshot is also the initial file list. Fail if an
    # edited file was omitted from its client patch and would ship stale.
    for name, data in files.items():
        if data != (ROOT/name).read_bytes():
            raise ValueError("Source not updated in the client archive: "+name)
    write(out,"client-changes.json",(json.dumps(index,indent=2,sort_keys=True)+"\n").encode())
    files["CLIENT-SHA256SUMS"]="".join(sha(d)+"  "+n+"\n" for n,d in sorted(files.items())).encode()
    dest=out/(NAME+"-source.tar.gz")
    with dest.open("wb") as f, gzip.GzipFile(filename="",fileobj=f,mode="wb",mtime=0) as gz, \
         tarfile.open(fileobj=gz,mode="w|",format=tarfile.GNU_FORMAT) as tar:
        for name,data in sorted(files.items()):
            info=tarfile.TarInfo(NAME+"/"+name)
            info.size=len(data)
            info.mode=mode(name)
            tar.addfile(info,io.BytesIO(data))
    print(sha(dest.read_bytes()),dest)
    if args.legacy:
        meta=json.loads(files["legal/runtime-components.json"])["components"][0]
        data=args.legacy.read_bytes()
        if sha(data)!=LEGACY_SHA or args.legacy.name!=meta["releaseSourceName"]:
            raise ValueError("Unexpected Windows runtime source")
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if z.testzip() or not all(meta["revision"] in n.split("/")[0] for n in z.namelist()):
                raise ValueError("Legacy source revision mismatch")
        write(out,meta["releaseSourceName"],data)

if __name__=="__main__":
    main()
