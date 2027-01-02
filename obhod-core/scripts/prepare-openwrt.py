#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare hash-pinned OpenWrt VM inputs. No package or driver installation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time

vm = importlib.import_module('openwrt-vm')
TARGETS = dict(amd64='x86/64', arm64='armsr/armv8', mipsle='malta/le')
ABI = {
    '24.10.4': dict(amd64='6.6.110-1-484466e2719a743506c36b4bb2103582',
                    arm64='6.6.110-1-b388b781da4bc000e0f3f3a5a1a34eac',
                    mipsle='6.6.110-1-b83ae814ca490c76dbd13f2c3af3c4c1'),
    '25.12.6': dict(amd64='6.12.112-1-b4125196ecec75391093e1e2edeba490',
                    arm64='6.12.112-1-67e205f26d0458c4d12f1fd315216398',
                    mipsle='6.12.112-1-781222125253ddb3b248afedb2143c4c')
}

def inputs(tools, version, arches):
    release = f'https://downloads.openwrt.org/releases/{version}'
    # The desktop fixture loads these exact LuCI assets for every target.
    rootfs, digest = vm.lab.ROOTFS[version]
    yield tools / rootfs, digest, f'{release}/targets/x86/64/openwrt-{version}-x86-64-rootfs.tar.gz'
    for arch in arches:
        sub = TARGETS[arch]
        target, package, *_ = vm.VM_TARGETS[arch]
        url = f'{release}/targets/{sub}'
        images = tools / 'vm'
        if arch == 'amd64':
            folder = images / version
            index = 'openwrt-modules.sha256'
            yield images / (version+'-kernel'), vm.KERNELS[version], f'{url}/openwrt-{version}-x86-64-generic-kernel.bin'
        else:
            folder = images / target / version
            index = 'openwrt-'+target+'.sha256'
            suffixes = (('armsr-armv8-generic-kernel.bin', 'armsr-armv8-rootfs.tar.gz') if target == 'armsr'
                        else ('malta-le-vmlinux.elf', 'malta-le-default-rootfs.tar.gz'))
            for suffix, expected in zip(suffixes, vm.IMAGES[arch,version]):
                name = f'openwrt-{version}-{suffix}'
                yield folder / name, expected, url+'/'+name
        ext = '.apk' if version.startswith('25.') else '.ipk'
        for line in (vm.BASE/'testdata'/index).read_text().splitlines():
            expected, item = line.split()
            name = Path(item).name
            if not name.endswith(ext):
                continue
            where = (url+'/kmods/'+ABI[version][arch] if name.startswith('kmod-')
                     else f'{release}/packages/{package}/base')
            yield folder / name, expected, where+'/'+name

def fetch(record, verify_only):
    dst, digest, url = record
    if dst.is_symlink():
        raise ValueError('Unexpected symlink '+str(dst))
    if dst.exists() or verify_only:
        vm.verified(dst, digest)
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dst.parent) as scratch:
        part = Path(scratch)/'download'
        for attempt in range(10):
            rc = subprocess.run(['curl', '--proto', '=https', '--proto-redir', '=https',
                                 '--http1.1', '--connect-timeout', '15', '--max-time', '90',
                                 '-fsSL', '--continue-at', '-', '-o', part, url]).returncode
            if rc == 0:
                vm.verified(part, digest)
                part.replace(dst)
                return
            if rc == 33:
                part.unlink(missing_ok=True)
            if rc == 22:
                break
            time.sleep(min(5, attempt+1))
    raise IOError('Could not download pinned file '+url)

def luci(tools, version, verify_only):
    path, checksum = vm.lab.ROOTFS[version]
    with tarfile.open(vm.verified(tools/path,checksum), 'r:gz') as tar:
        for location, name in [('resources/luci.js', 'luci-'+version+'.js'),
                               ('bootstrap/cascade.css','luci-bootstrap-'+version+'.css')]:
            member = tar.getmember('./www/luci-static/'+location)
            if not member.isfile() or member.size > 2**20:
                raise ValueError(location)
            payload = tar.extractfile(member).read()
            dst = tools/name
            if not verify_only and not dst.exists():
                with dst.open('xb') as f:
                    f.write(payload)
            vm.verified(dst, hashlib.sha256(payload).hexdigest())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tools', type=Path, default=vm.lab.TOOLS)
    parser.add_argument('--versions', nargs='+', choices=ABI, default=list(ABI))
    parser.add_argument('--arches', nargs='+', choices=TARGETS, default=list(TARGETS))
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--verify', action='store_true', help='check all cached inputs offline')
    group.add_argument('--urls', action='store_true', help='print SHA-256 and download URL without fetching')
    args = parser.parse_args()
    records = [r for v in dict.fromkeys(args.versions) for r in inputs(args.tools,v,dict.fromkeys(args.arches))]
    if args.urls:
        for dst, digest, url in records:
            print(digest, url)
        return
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda r: fetch(r,args.verify), records))
    for version in args.versions:
        luci(args.tools, version, args.verify)
    print('PASS', len(records),'pinned VM inputs and LuCI assets', args.tools)

if __name__ == '__main__':
    main()
