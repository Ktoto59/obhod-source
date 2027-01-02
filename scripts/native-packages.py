#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build optional experimental OpenWrt packages, without changing release/."""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

app = importlib.import_module('build-openwrt-packages')
ARCHES = {'mipsel_24kc': ('mipsle', 8), 'aarch64_cortex-a53': ('arm64', 183), 'x86_64': ('amd64', 62),
          'aarch64_generic': ('arm64', 183)}  # armsr QEMU test guest
# Reserve four distinct revisions per build, all newer than the previous full.
PROFILES = {'minimal': 25, 'standard': 26, 'router': 27, 'full': 28}
VERSION = '0.2.0'
PACKAGE = 'obhod-core-native'
DEPS = ['ca-bundle', 'kmod-tun', 'firewall4']

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify(source, cpu):
    exe = source/'obhod-core'
    binary = exe.read_bytes()
    header = binary[:20]
    if (header[:4] != b'\x7fELF' or header[5] != 1 or struct.unpack_from('<H',header,18)[0] != cpu or
            header[4] != (1 if cpu == 8 else 2) or
            (source/'SHA256SUMS').read_text().split() != [hashlib.sha256(binary).hexdigest(),'obhod-core']):
        raise ValueError(f'Assembly mismatch for {source}')
    meta = subprocess.check_output(['go','version','-m',exe],text=True)
    if 'CGO_ENABLED=0' not in meta or (cpu == 8 and 'GOMIPS=softfloat' not in meta):
        raise ValueError('Incompatible CGO or floating point ABI')
    return binary

def core(source, arch, profile, out, apk, notices):
    goarch, cpu = ARCHES[arch]
    revision = PROFILES[profile]
    directory = source/profile/('linux-'+goarch)
    binary = verify(directory, cpu)
    info = dict(profile=profile, arch=arch, build=VERSION+'-exp.8', tags=(directory/'tags.txt').read_text().strip(),
                sha256=hashlib.sha256(binary).hexdigest())
    files = {'usr/bin/obhod-core': (binary, 0o755)}
    # A glob matching just the one runtime file is optional when the service
    # is down. fw4 loads the three owned hooks in its own nft transaction.
    files['usr/share/nftables.d/ruleset-post/20-obhod-native.nft'] = (
        b'include "/var/run/obhod/fw4-native.nf[t]"\n', 0o644)
    prefix = 'usr/share/obhod-core-native/'
    for doc in ('NOTICE','COPYING','THIRD-PARTY.txt'):
        files[prefix+doc] = ((notices/doc).read_bytes(), 0o644)
    files[prefix+'build.json'] = ((json.dumps(info, sort_keys=True)+'\n').encode(), 0o644)
    desc = f'Experimental Obhod Native Core ({profile}). Explicit opt-in only.'
    out.mkdir(parents=True, exist_ok=True)
    control = f"""Package: {PACKAGE}
Version: {VERSION}-{revision}
Architecture: {arch}
Maintainer: Obhod contributors
License: GPL-3.0-or-later
Section: net
Depends: {', '.join(DEPS)}
Description: {desc}
"""
    ipk = out/f'{PACKAGE}_{VERSION}-{revision}_{arch}.ipk'
    ipk.write_bytes(app.tar_bytes({'debian-binary': (b'2.0\n',0o644),
                                   'control.tar.gz': (app.tar_bytes({'control': (control.encode(),0o644)}),0o644),
                                   'data.tar.gz': (app.tar_bytes(files),0o644)}))
    # Separate directories, so the filename also works in a local APK index.
    apkfile = out/f'{PACKAGE}-{VERSION}-r{revision}.apk'
    with tempfile.TemporaryDirectory(prefix='native-pkg-') as tmp:
        root = Path(tmp)/'stage'
        for name, (data, mode) in files.items():
            entry = root/name
            entry.parent.mkdir(parents=True, exist_ok=True)
            entry.write_bytes(data)
            entry.chmod(mode)
        cmd = [apk,'mkpkg','--info','name:'+PACKAGE,'--info',f'version:{VERSION}-r{revision}',
               '--info','arch:'+arch,'--info','license:GPL-3.0-or-later',
               '--info','maintainer:Obhod contributors','--info','description:'+desc,
               '--info','depends:'+' '.join(DEPS),'--files',root,'--output',apkfile]
        subprocess.run(cmd,check=True,env={**os.environ,'SOURCE_DATE_EPOCH':'0'})
        unpacked = Path(tmp)/'check'
        unpacked.mkdir()
        subprocess.run([apk,'--allow-untrusted','extract','--destination',unpacked,apkfile],
                       check=True,stdout=subprocess.DEVNULL)
        for name,(data,mode) in files.items():
            target = unpacked/name
            if target.read_bytes() != data or target.stat().st_mode & 0o777 != mode:
                raise ValueError('APK verification failed '+name)
    return [dict(path=p, installedBytes=sum(len(v[0]) for v in files.values()), **info)
            for p in (ipk,apkfile)]

def clients(out, apk):
    # One additional numeric component keeps these apart from stock release packages.
    version = app.VERSION+'.15'
    def contents(package):
        files = original(package)
        files[f'usr/share/{package}/NOTICE'] = ((app.ROOT/'NOTICE').read_bytes(),0o644)
        if package == 'obhod':
            files['usr/share/obhod/version'] = ((version+'\n').encode(),0o644)
        return files
    original = app.source_files
    old = app.VERSION
    deps = app.DEPS
    out.mkdir(parents=True, exist_ok=True)
    try:
        # Legacy bootstrap uses ucode's socket module when switching back.
        app.DEPS = list(dict.fromkeys([*deps, 'ucode-mod-socket']))
        app.VERSION = version
        app.source_files = contents
        for name in ('obhod','luci-app-obhod'):
            app.build(name,out,apk)
    finally:
        app.VERSION = old
        app.DEPS = deps
        app.source_files = original
    return [dict(path=p, profile='client',arch='all')
            for p in sorted(out.glob('*'+version+'*')) if p.suffix in ('.ipk','.apk')]

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--matrix',type=Path,required=True)
    cli.add_argument('--notices',type=Path,required=True)
    cli.add_argument('--output',type=Path,required=True)
    cli.add_argument('--apk',default='apk')
    cli.add_argument('--profiles',choices=list(PROFILES),nargs='+',default=list(PROFILES))
    cli.add_argument('--arches',choices=list(ARCHES),nargs='+',default=list(ARCHES))
    args = cli.parse_args()
    out = args.output.resolve()
    os.umask(0o022)
    rows = clients(out/'client',args.apk)
    for profile in args.profiles:
        for arch in args.arches:
            rows.extend(core(args.matrix,arch,profile,out/profile/arch,args.apk,args.notices))
    for item in rows:
        path = item.pop('path')
        item.update(filename=path.relative_to(out).as_posix(), release='24.10' if path.suffix=='.ipk' else '25.12',
                    packageSHA256=digest(path),bytes=path.stat().st_size)
    (out/'packages.json').write_text(json.dumps(rows,indent=2)+'\n')
    sums = [r['packageSHA256']+'  '+r['filename'] for r in rows]
    sums.append(digest(out/'packages.json')+'  packages.json')
    (out/'SHA256SUMS').write_text('\n'.join(sums)+'\n')
    print(len(rows),'local packages in',out)

if __name__ == '__main__':
    main()
