#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise both directions of journal migration on loopback, including staged listeners."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import threading
from accept import LO, Direct, Exit, Runner, download, port, serve, socks


def checksum(raw):
    return hashlib.sha256(raw).hexdigest()


def run(old, new, result):
    with contextlib.ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        events, gate = [], threading.Event()
        gate.set()
        target = serve(stack, Direct, 'direct', events, gate)
        direct = serve(stack, Direct, 'direct', events, gate)
        denied = serve(stack, Direct, 'direct', events, gate)
        nodes = []
        for name in 'AB':
            _, p = serve(stack, Exit, name, events, gate)
            nodes.append(dict(id=name, type='socks5', server=LO, port=p))
        ports = []
        while len(ports) < 3:
            n = port()
            if n not in ports:
                ports.append(n)
        path = work / 'sites.json'
        names = [f'site{i:06d}.lab.test' for i in range(16000)]
        data = json.dumps(dict(version=3, rules=[dict(domain_suffix=names)]), separators=(',', ':')).encode()
        result['source'] = dict(count=len(names), bytes=len(data), sha256=checksum(data))
        path.write_bytes(data)

        def profile(revision, base, p, choice):
            return dict(schema=1, revision=revision, base=base,
                        listen=f'{LO}:{ports[p]}', final='block', nodes=nodes,
                        lists=[dict(id='sites', path=str(path), format='source', sha256=checksum(data))],
                        groups=[dict(id='g', members=list('AB'), selected=choice)],
                        rules=[dict(id='control', cidrs=[LO+'/32'], ports=[direct[1]], target='direct'),
                               dict(id='selected', cidrs=[LO+'/32'], ports=[target[1]], target='g'),
                               dict(id='names', lists=['sites'], target='g')])

        def check(r, who, rev, pending, p, choice, label):
            status = r.call('status')
            assert status['active'] == rev and status.get('pending', '') == pending, status
            assert status['saved'] == (pending or rev) and status['pid'] == r.process.pid
            start = len(events)
            proxy = LO, ports[p]
            download(proxy, target, choice)
            download(proxy, direct, 'direct')
            socks(proxy, denied, deny=True)
            received = events[start:]
            assert received == [(choice, 'TCP', target), ('direct', 'TCP', direct)], received
            raw = r.state.read_bytes()
            result['steps'].append(dict(label=label, version=who, active=rev, pending=pending, listener=p,
                                        exit=choice, control='direct', blocked=0,
                                        received=[x[0] for x in received], journalBytes=len(raw),
                                        journal=checksum(raw), pid=status['pid'], started=status['started']))

        def launch(binary, confirm=False):
            r = Runner(binary, work)
            stack.callback(r.stop)
            r.start(*(['-confirm-pending'] if confirm else []))
            return r

        def finish(r, killed=False):
            if killed:
                r.process.kill()
                r.process.wait(timeout=5)
                assert r.process.returncode != 0
            else:
                r.stop()
                assert r.process.returncode == 0
            result['exits'].append(dict(pid=r.process.pid, returncode=r.process.returncode, intentionalKill=killed))

        Runner(old, work).write(profile('old-1', '', 0, 'A'))
        r = launch(old)
        check(r, 'A', 'old-1', '', 0, 'A', 'fresh')
        assert r.call('apply', profile('old-2', 'old-1', 0, 'B'))['result'] == 'applied'
        draft = profile('old-3', 'old-2', 1, 'A')
        assert r.call('apply', draft, 5)['result'] == 'restart_required'
        check(r, 'A', 'old-2', 'old-3', 0, 'B', 'stage-old')
        finish(r)
        path.unlink()
        r.file.unlink()
        r = launch(new)
        check(r, 'B', 'old-2', 'old-3', 0, 'B', 'upgrade-offline')
        assert result['steps'][-1]['journal'] == result['steps'][-2]['journal']
        finish(r)
        r = launch(new, True)
        check(r, 'B', 'old-3', '', 1, 'A', 'confirm-old-on-new')
        path.write_bytes(data)
        assert r.call('apply', profile('new-1', 'old-3', 1, 'B'))['result'] == 'applied'
        check(r, 'B', 'new-1', '', 1, 'B', 'write-new')
        draft = profile('new-2', 'new-1', 2, 'A')
        assert r.call('apply', draft, 5)['result'] == 'restart_required'
        check(r, 'B', 'new-1', 'new-2', 1, 'B', 'stage-new')
        path.unlink()
        finish(r, True)
        r = launch(old)
        check(r, 'A', 'new-1', 'new-2', 1, 'B', 'downgrade-offline')
        assert result['steps'][-1]['journal'] == result['steps'][-2]['journal']
        finish(r)
        r = launch(old, True)
        check(r, 'A', 'new-2', '', 2, 'A', 'confirm-new-on-old')
        finish(r)
        r = launch(new)
        check(r, 'B', 'new-2', '', 2, 'A', 'upgrade-again')
        finish(r)
        assert len(events) == 2*len(result['steps'])
        result['result'] = 'PASS'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('old', type=Path)
    parser.add_argument('new', type=Path)
    args = parser.parse_args()
    report = dict(result='FAIL', platform=platform.platform(), steps=[], exits=[])
    try:
        for key, binary in [('A', args.old), ('B', args.new)]:
            report[key] = dict(sha256=checksum(binary.read_bytes()),
                               version=json.loads(subprocess.check_output([str(binary.resolve()),'version'])))
        run(args.old, args.new, report)
    finally:
        print(json.dumps(report, indent=2), flush=True)
