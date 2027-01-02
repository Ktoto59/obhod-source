#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Nested memory.max with old flows. Run only in a fresh PID, mount and network namespace."""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from accept import DATA, LO, Direct, Exit, Runner, download, port, serve
from benchstats import sample

spec = importlib.util.spec_from_file_location("resource_lab", Path(__file__).with_name("resource-lab.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
MIB = 1 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stats(group):
    info = {k: int(v) for k, v in (row.split() for row in (group / 'memory.events').read_text().splitlines())}
    for field in ('current', 'peak'):
        p = group / ('memory.' + field)
        if p.exists():
            info[field] = int(p.read_text())
    return info


def exercise(binary, group, out):
    with contextlib.ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        gate, events = threading.Event(), []
        target = serve(stack, Direct, "direct", events, gate)
        exits = [serve(stack, Exit, name, events, gate) for name in ('A', 'B')]
        proxy = (LO, port())
        runner = Runner(binary, work)
        base = runner.command
        # Join before exec so the initial heap is charged to the same group.
        runner.command = ["sh", "-ec", 'echo $$ > "$1/cgroup.procs"; shift; exec "$@"', '_', str(group), *base]
        nodes = [dict(id=n, type="socks5", server=LO, port=p)
                 for n, (_, p) in zip(('A', 'B'), exits)]
        for n in range(19):
            nodes.append(dict(nodes[0], id='n'+str(n)))
        def config(i):
            return dict(schema=1, revision=f'r{i}', base=f'r{i-1}' if i else '',
                        listen='%s:%d' % proxy, final='block', nodes=nodes,
                        groups=[dict(id='g', members=[n['id'] for n in nodes], selected='AB'[i%2])],
                        rules=[dict(id='loop', cidrs=[LO+'/32'], target='g')])
        def apply(c):
            return lab.frame(runner, dict(ipc=1, command='apply', config=c))
        def status():
            r = lab.frame(runner, dict(ipc=1, command='status', metrics=True))
            assert r['pid'] == first['pid'] and r['started'] == first['started']
            return dict(revision=r['active'], old=r['oldFlows'], go=r['metrics'], proc=sample(runner.process))
        runner.write(config(0))
        stack.callback(runner.stop)
        stack.callback(gate.set)
        first = runner.start()
        runner.command = base
        held = []
        for i in range(4):
            if i:
                assert apply(config(i))['result'] == 'applied'
            held.append(download(proxy, target, 'AB'[i%2], True))
        out['held'] = status()
        assert out['held']['go']['oldGenerations'] == 3
        candidate = config(4)
        lists = []
        for i in range(9):
            names = [f'site{j:06d}.lab.test' for j in range(i, 100000, 9)]
            path = work / f'list{i}.json'
            data = json.dumps(dict(version=3, rules=[dict(domain_suffix=names)]), separators=(',', ':')).encode()
            path.write_bytes(data)
            lists.append(dict(id=f'l{i}', path=str(path), sha256=sha(data), format='source'))
        candidate['lists'] = lists
        candidate['rules'].append(dict(id='domains', lists=[d['id'] for d in lists], target='g'))
        out.update(names=100000, lists=[l['sha256'] for l in lists], nodes=len(nodes))
        prior = sha(runner.state.read_bytes())
        # Keep the filler out of the process being measured. No old allocations
        # are moved out of its cgroup and no mount hides the actual cgroup path.
        with subprocess.Popen([sys.executable, '-c', """
import pathlib, os, sys
root=pathlib.Path(sys.argv[1])
(root/'cgroup.procs').write_text(str(os.getpid()))
limit=int((root/'memory.max').read_text())
blocks=[]
while int((root/'memory.current').read_text()) < limit - (11<<20):
    blocks.append(bytearray(1<<20))
print('ready',flush=True)
sys.stdin.read(1)
""", str(group)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as filler:
            try:
                assert filler.stdout.readline().strip() == 'ready'
                out['underPressure'] = stats(group)
                # Low-risk canary: a small plan must see the 12 MiB reserve.
                probe = lab.frame(runner, dict(ipc=1, command='plan', config=config(4)))
                out['canary'] = probe.get('error', {}).get('code', probe.get('result'))
                if out['canary'] != 'resource_limit':
                    raise AssertionError('nested memory limit invisible; unsafe to try a large update')
                r = apply(candidate)
                out['refused'] = r.get('error', {}).get('code')
                assert out['refused'] == 'resource_limit' and r['active'] == 'r3' and r['generation'] == 4
                assert prior == sha(runner.state.read_bytes())
                download(proxy, target, 'B')
                out['afterFailure'] = status()
            finally:
                filler.stdin.close()
        assert filler.returncode == 0
        out['released'] = stats(group)
        # Repeat the identical document without the filler, still within 96 MiB.
        r = apply(candidate)
        out['withoutFiller'] = r.get('error', {}).get('code', r.get('result'))
        if out['withoutFiller'] == 'resource_limit':
            assert r['active'] == 'r3' and prior == sha(runner.state.read_bytes())
            download(proxy, target, 'B')
            (group / 'memory.max').write_text('max')
            r = apply(candidate)
        assert r['result'] == 'applied' and r['active'] == 'r4' and r['generation'] == 5, r
        download(proxy, target, 'A')
        out['afterRetry'] = status()
        assert out['afterRetry']['go']['oldGenerations'] == 4
        gate.set()
        checks = []
        for sock, reply, start in held:
            checks.append(sha(start + reply.read()))
            reply.close()
            sock.close()
        out['downloads'] = checks
        assert checks == [sha(DATA)] * 4 and len(events) in (6,7)
        time.sleep(2)
        out['idle'] = status()
        assert out['idle']['old'] == out['idle']['go']['heldOutbounds'] == 0
        runner.stop()
        out['exit'] = runner.process.returncode
        assert out['exit'] == 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('binary', type=Path)
    args = p.parse_args()
    if os.getpid() != 1 or os.name != 'posix' or Path('/proc/self/cgroup').read_text().strip() != '0::/':
        raise RuntimeError('use unshare -m -n -p -f --mount-proc with a private test root')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    group = Path(tempfile.mkdtemp(prefix='obhod-nested-', dir='/sys/fs/cgroup'))
    out = dict(result='FAIL', binary=sha(args.binary.read_bytes()), limit=96*MIB)
    try:
        (group/'memory.max').write_text(str(out['limit']))
        if (group/'memory.swap.max').exists():
            (group/'memory.swap.max').write_text('0')
        out['before'] = stats(group)
        exercise(args.binary, group, out)
        out['after'] = stats(group)
        assert all(out['after'][k] == out['before'][k] for k in ('oom','oom_kill'))
        out['result'] = 'PASS'
    finally:
        out['final'] = stats(group)
        print(json.dumps(out, indent=2), flush=True)
        group.rmdir()


if __name__ == '__main__':
    main()
