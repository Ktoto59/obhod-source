#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproducible, offline, pinned Go source bundle. No user files or caches."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import tarfile
import re

from notices import CORE, go, modules

NAME='obhod-core-0.2.0-experimental'
BUILD="""#!/bin/sh
set -eu
cd "$(dirname "$0")"
export GOTOOLCHAIN=local GOWORK=off
export GOPROXY="$(python3 -c 'from pathlib import Path; print(Path("proxy").resolve().as_uri())')"
case "$(go version)" in "go version go1.26.10 "*) ;; *) echo 'Go 1.26.10 required' >&2;exit 1;; esac
cd obhod-core
go mod download
go mod verify
sh scripts/matrix.sh "${1:-../binaries}"
"""
REBUILD_ADAPTERS="""#!/bin/sh
set -eu
cd "$(dirname "$0")"
export GOTOOLCHAIN=local GOWORK=off
export GOPROXY="$(python3 -c 'from pathlib import Path; print(Path("proxy").resolve().as_uri())')"
cd obhod-core
python3 scripts/import-reality.py ../upstream
python3 scripts/import-trojan.py ../upstream
python3 scripts/import-vision.py
python3 scripts/import-anytls.py
"""
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def esc(txt):
    return re.sub('[A-Z]',lambda m:'!'+m.group().lower(),txt)

def collect(source, notices):
    go('mod','verify')
    files={'BUILD.sh':BUILD.encode(),'REBUILD-ADAPTERS.sh':REBUILD_ADAPTERS.encode()}
    # The stand-alone loopback test and the distribution scripts are Apache-2.0.
    for item in ('LICENSE','NOTICE'):
        files[item]=CORE.parent/item
    for key in ['go.mod','go.sum','COPYING','NOTICE','WINTUN-LICENSE.txt']:
        files['obhod-core/'+key]=CORE/key
    for directory in ('cmd','internal','testdata','scripts'):
        for item in sorted((CORE/directory).rglob('*')):
            if not item.is_file() or '__pycache__' in item.parts or item.is_symlink():
                continue
            if item.name!='LICENSE' and item.suffix not in ('.py','.go','.sh','.ps1','.json','.b64','.sha256','.txt','.md','.html'):
                raise ValueError('Review new file before bundling '+str(item))
            files['obhod-core/'+item.relative_to(CORE).as_posix()]=item
    for name in ('modules.json','THIRD-PARTY.txt'):
        files[name]=notices/name
    for item in sorted((CORE.parent/'docs/native-core').glob('*.md')):
        if item.name!='STATUS.md':
            files['docs/native-core/'+item.name]=item
    original=source/'common/tls/reality_client.go'
    if sha(original)!='c4ac64433d5fce2c4f40ad0e49ed73f90259861c2553307fb394559c923f6b68':
        raise ValueError('Use the upstream client from revision 628cb31f')
    files['upstream/common/tls/reality_client.go']=original
    trojan=source/'transport/trojan/protocol.go'
    if sha(trojan)!='bd049d86425a458991dc84c5897577216c47f0d9e66fb0947eaf6c63e1743e8a':
        raise ValueError('Use the upstream Trojan client from revision 628cb31f')
    files['upstream/transport/trojan/protocol.go']=trojan
    files['upstream/LICENSE']=CORE/'internal/reality/LICENSE'
    cache=Path(go('env','GOMODCACHE').strip())/'cache/download'
    for mod in modules():
        name=esc(mod['Path'])+'/@v/'+esc(mod['Version'])
        for suffix in ('.info','.mod'):
            key=name+suffix
            if (cache/key).is_file():
                files['proxy/'+key]=cache/key
    for line in (CORE/'go.sum').read_text().splitlines():
        path,version,check=line.split()
        name=esc(path)+'/@v/'+esc(version.split('/')[0])
        if version.endswith('/go.mod'):
            suffixes=('.mod',)
        else:
            if (cache/(name+'.ziphash')).read_text().strip()!=check:
                raise ValueError('Unexpected module checksum '+path)
            suffixes=('.zip','.info')
        for suffix in suffixes:
            files['proxy/'+name+suffix]=cache/(name+suffix)
    return files

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--upstream',type=Path,required=True,help='verified 1.13.21-obhod.5 source directory')
    cli.add_argument('--packages',type=Path,required=True)
    args=cli.parse_args()
    files=collect(args.upstream,args.packages/'notices')
    out=args.packages/(NAME+'-source.tar.gz')
    hashes=[]
    for name,contents in sorted(files.items()):
        checksum=sha(contents) if isinstance(contents,Path) else hashlib.sha256(contents).hexdigest()
        hashes.append(checksum+'  '+name+'\n')
    files['SHA256SUMS']=''.join(hashes).encode()
    with out.open('wb') as fout, gzip.GzipFile(filename='',mode='wb',fileobj=fout,mtime=0,compresslevel=1) as z, \
         tarfile.open(fileobj=z,mode='w|',format=tarfile.GNU_FORMAT) as tar:
        for name,contents in sorted(files.items()):
            buf=contents.read_bytes() if isinstance(contents,Path) else contents
            meta=tarfile.TarInfo(NAME+'/'+name)
            meta.size=len(buf)
            meta.mode=0o755 if name.endswith('.sh') else 0o644
            tar.addfile(meta, io.BytesIO(buf))
    print(sha(out),out)

if __name__=='__main__':
    main()
