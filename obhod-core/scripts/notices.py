#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Extract license texts for bundled modules from a verified Go cache."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

CORE = Path(__file__).resolve().parents[1]
PREFIXES = ('license', 'licence', 'notice', 'copyright', 'copying', 'patents', 'authors')

def go(*args):
    return subprocess.check_output(['go', *args], cwd=CORE, text=True)

def modules():
    text = go('list', '-mod=readonly', '-m', '-json', 'all')
    dec = json.JSONDecoder()
    while text.strip():
        mod, pos = dec.raw_decode(text.lstrip())
        text = text.lstrip()[pos:]
        if not mod.get('Main'):
            yield mod.get('Replace', mod)

def notices(out, matrix):
    go('mod', 'verify')
    tools = [Path(go('env', 'GOROOT').strip())]
    paths = {go('version').strip().split()[2]: tools[0]}
    shipped = set()
    profiles = {}
    for ver in sorted(matrix.glob('*/*/version.txt')):
        name = ver.parent.relative_to(matrix).as_posix()
        deps = [m.group(1) for m in re.finditer(r'^\s*(?:dep|=>)\s+(\S+)\s+\S+[ \t]+h1:', ver.read_text(), re.M)]
        if not deps or 'github.com/sagernet/sing' not in deps:
            raise ValueError(f'Missing go version -m for {name}')
        profiles[name] = sorted(deps)
        shipped.update(deps)
    if not shipped:
        raise ValueError('No binary metadata')
    for mod in modules():
        if mod['Path'] in shipped:
            shipped.remove(mod['Path'])
            paths[mod['Path']+' '+mod['Version']] = Path(mod['Dir'])
    if shipped:
        raise ValueError(f'Missing license inputs {shipped}')
    paths['SagerNet/sing-box client excerpts (REALITY and Trojan) 628cb31ffa79'] = CORE/'internal/reality'
    out.mkdir(parents=True, exist_ok=True)
    docs = {}
    for component, path in sorted(paths.items()):
        roots = [path] if path in tools else sorted([path, *[d for d in path.rglob('*') if d.is_dir() and not d.is_symlink()]])
        found = False
        for directory in roots:
            for f in sorted(directory.iterdir()):
                if (not f.is_file() or f.is_symlink() or not f.name.lower().startswith(PREFIXES)
                    or f.suffix.lower() not in ('','.txt','.md','.rst','.bsd','.mit','.apache','.license')):
                    continue
                if f.parent == path:
                    found = True
                data = f.read_bytes().decode('utf8', errors='replace')
                docs.setdefault(data, []).append(component+' / '+str(f.relative_to(path)))
        if not found:
            raise ValueError(f'License missing for {component}')
    contents = ['Notices for the complete Obhod Native Core build matrix. Individual builds use a subset.']
    for data, users in docs.items():
        contents.extend(['='*72, '\n'.join(users), '', data])
    (out/'THIRD-PARTY.txt').write_text('\n'.join(contents)+'\n', encoding='utf8')
    (out/'modules.json').write_text(json.dumps(profiles,indent=2)+'\n')
    for name in ('COPYING','NOTICE','WINTUN-LICENSE.txt'):
        (out/name).write_bytes((CORE/name).read_bytes())
    for name, path in paths.items():
        if name.startswith('github.com/sagernet/sing-tun '):
            dll = path/'internal/wintun/amd64/wintun.dll'
            if hashlib.sha256(dll.read_bytes()).hexdigest() != 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce':
                raise ValueError('Wintun changed. Verify the upstream archive and terms again.')
    print(len(paths),'components,',len(docs),'distinct notices,',len(profiles),'binaries')

if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('matrix',type=Path)
    cli.add_argument('output',type=Path)
    opts = cli.parse_args()
    notices(opts.output,opts.matrix)
