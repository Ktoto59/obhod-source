#!/usr/bin/env python3
"""DNS handoff regressions using real OpenWrt UCI/ucode in disposable chroots."""
import importlib.util
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import threading
import time
import unittest

spec = importlib.util.spec_from_file_location('audit', Path(__file__).with_name('test-openwrt-audit.py'))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class Restart(unittest.TestCase):
    manager = 'apk'
    setUp = audit.Audit.setUp
    run_in = audit.Audit.run_in
    write = audit.Audit.write

    def fixture(self):
        self.write('etc/config/dhcp', "config dnsmasq 'main'\n option noresolv '0'\n list server '192.0.2.53'\n option cachesize '150'\n")
        self.write('etc/config/obhod', "config obhod 'main'\n option enabled '1'\n")
        self.write('etc/obhod/settings.json', '{"options":{"manageDns":true}}')
        self.write('etc/init.d/dnsmasq', '#!/bin/sh\necho restart >> /tmp/dns-restarts\n[ ! -f /tmp/fail-restart ]\n')
        self.addCleanup(self.kill_watcher)

    def kill_watcher(self):
        marker = self.lab/'var/run/obhod/dns-watch'
        if marker.exists():
            try: os.kill(int(marker.read_text().split()[1]), signal.SIGKILL)
            except ProcessLookupError: pass

    def dns(self, *args, code=0):
        r = self.run_in('/usr/libexec/obhod/dns', *args)
        self.assertEqual(r.returncode, code, (args, r.stdout, r.stderr))
        return r

    def server(self):
        return self.run_in('/sbin/uci', 'get', 'dhcp.main.server').stdout.strip()

    def wait(self, condition, seconds=8):
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, 'Timed out waiting for transition')
            time.sleep(.01)

    def spawn_run(self):
        p = subprocess.Popen(['chroot', str(self.lab), '/usr/libexec/obhod/run'],
                             start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def cleanup():
            try: os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            p.communicate(timeout=5)
        self.addCleanup(cleanup)
        self.wait(lambda: (self.lab/'var/run/obhod/ready').exists() or p.poll() is not None)
        self.assertIsNone(p.poll(), p.communicate() if p.poll() is not None else '')
        return p

    def native_publication(self, interrupt, *, late=False):
        # Interleave the first DNS drain with a worker already preparing,
        # or a respawn that only arrives after stop has begun.
        self.fixture()
        self.write('etc/obhod/settings.json', '{"backend":"native","options":{"manageDns":true}}')
        self.write('var/run/obhod/native.state', '/etc/obhod/native')
        self.write('usr/bin/obhod-core', r'''#!/bin/sh
case "$1" in
 run) echo $$ >/tmp/core; echo '{}'; exec /bin/sleep 60 ;;
 status) printf '{"pid":%s}\n' "$(cat /tmp/core)" ;;
esac
''')
        self.write('usr/libexec/obhod/native', '''#!/bin/sh
if [ "$1" = prepare ]; then
    touch /tmp/preparing
    if [ -p /tmp/prepare ]; then read -r token </tmp/prepare || exit 1; fi
fi
if [ "$1" = recover ]; then touch /tmp/recovered; fi
''')
        self.write('usr/libexec/obhod/dns', '''#!/bin/sh
case "$1" in
 restore)
  if [ ! -e /tmp/drained ]; then
    touch /tmp/draining
    read -r token </tmp/resume || exit 1
    touch /tmp/drained
  fi ;;
 guard|ready) echo "$1" >> /tmp/published ;;
esac
''')
        self.write('etc/init.d/obhod', '''#!/bin/sh
[ "$1" = stop ] && kill "$(cat /var/run/obhod/run-pid)"
''')
        self.write('bin/wait-probe/sleep', '''#!/bin/sh
if [ -e /tmp/draining ] && { [ ! -e /tmp/preparing ] || [ -e /tmp/recovered ]; }; then touch /tmp/waiting; fi
exec /bin/sleep "$@"
''')
        def launch(cmd, *args):
            proc = subprocess.Popen(['chroot', str(self.lab), '/bin/sh', '-c',
                                     'PATH=/bin/wait-probe:$PATH; exec "$@"', '_',
                                     '/usr/libexec/obhod/'+cmd, *args], start_new_session=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            def cleanup():
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                proc.communicate(timeout=5)
            self.addCleanup(cleanup)
            return proc
        tmp = self.lab/'tmp'
        def barrier(name):
            os.mkfifo(tmp/name)
            fd = os.open(tmp/name, os.O_RDWR | os.O_NONBLOCK)
            self.addCleanup(os.close, fd)
            return fd
        release = barrier('resume')
        if not late:
            prepare = barrier('prepare')
            worker = launch('run-native')
            self.wait(lambda: (tmp/'preparing').exists())
        stop = launch('control','stop')
        self.wait(lambda: (tmp/'draining').exists())
        if late:
            worker = launch('run-native')
        else:
            os.write(prepare, b'continue\n')
        self.wait(lambda: (tmp/'waiting').exists() or (tmp/'published').exists())
        self.assertFalse((tmp/'published').exists(), 'respawn published DNS during stop')
        if late:
            self.assertFalse((tmp/'preparing').exists(), 'late respawn prepared Native during stop')
            self.assertFalse((tmp/'core').exists())
        else:
            self.assertTrue((tmp/'recovered').exists())
        self.assertIsNone(worker.poll())
        if interrupt:
            stop.kill()
            stop.wait(timeout=4)
            # Even with the drain subprocess still alive, the worker must
            # regain the right to publish when the stop owner dies.
            self.wait(lambda: (tmp/'published').exists() and 'ready' in (tmp/'published').read_text())
            self.assertEqual((tmp/'published').read_text().splitlines(), ['guard','ready'])
            self.assertTrue((tmp/'recovered').exists())
            os.write(release, b'done\n')
            worker.terminate()
            worker.communicate(timeout=5)
        else:
            os.write(release, b'done\n')
            worker.communicate(timeout=5)
            _, err = stop.communicate(timeout=5)
            self.assertEqual(stop.returncode, 0, err)
            self.assertEqual(self.run_in('/sbin/uci','get','obhod.main.enabled').stdout.strip(), '0')
            self.assertFalse((tmp/'published').exists())
            if late:
                self.assertFalse((tmp/'preparing').exists())

    def test_native_stop_blocks_respawn_dns(self):
        self.native_publication(False)

    def test_interrupted_stop_releases_dns_publication(self):
        self.native_publication(True)

    def test_stop_holds_late_respawn_before_prepare(self):
        self.native_publication(False, late=True)

    def test_interrupted_stop_releases_late_respawn(self):
        self.native_publication(True, late=True)

    def legacy_term_during_dns(self, publishing):
        # The managed core must get TERM while a DNS transaction is still
        # blocked. procd kills the worker after 15s even if FD 8 is busy.
        self.fixture()
        self.write('proc/net/tcp', ' 0: 0100007F:041D 00000000:0000 0A \n 1: 0100007F:0483 00000000:0000 0A \n')
        self.write('var/run/obhod/bootstrap.json', '{"inbounds":[]}')
        self.write('usr/bin/sing-box', '''#!/bin/sh
trap 'echo term > /tmp/core-term; kill "$timer"; wait "$timer"; exit 0' TERM
sleep 60 & timer=$!
echo $$ > /tmp/core
wait "$timer"
''')
        self.write('usr/libexec/obhod/monitor', '#!/bin/sh\nexec sleep 60\n')
        runtime = self.lab/'var/run/obhod'
        gate = self.lab/'tmp/gate'
        os.mkfifo(gate)
        fd = os.open(gate, os.O_RDWR)
        self.addCleanup(os.close, fd)
        dns = self.lab/'usr/libexec/obhod/dns'
        src = dns.read_text()
        needle = 'publish_ready=1' if publishing else 'restore-unless-held)'
        self.assertEqual(src.count(needle), 1)
        src = src.replace(needle, needle + '\n\t\techo locked > /tmp/locked\n\t\tread -r resume < /tmp/gate')
        # If ready committed after cancellation, observing just its eventual
        # absence in the parent could hide a false readiness notification.
        self.assertEqual(src.count('exit "$result"'), 1)
        dns.write_text(src.replace('exit "$result"', '''if [ -e /tmp/core-term ] && [ -e "$RUN/ready" ]; then
        echo late > /tmp/late
    fi
    exit "$result"'''))
        process = subprocess.Popen(['chroot', str(self.lab), '/usr/libexec/obhod/run'],
                                   start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            def reached(path):
                self.wait(lambda: path.exists() or process.poll() is not None)
                self.assertIsNone(process.poll(), process.communicate() if process.poll() is not None else '')
            if not publishing:
                reached(runtime/'ready')
                process.terminate()
            reached(self.lab/'tmp/locked')
            self.assertTrue((self.lab/'tmp/core').is_file())
            with (self.lab/'var/lock/obhod-dns.guard').open('a') as lock:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if publishing:
                process.terminate()
            self.wait(lambda: (self.lab/'tmp/core-term').is_file(), seconds=15)
            self.wait(lambda: not (runtime/'ready').exists())
            os.write(fd, b'resume\n')
            out, err = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 143, (out, err))
            self.assertFalse((self.lab/'tmp/late').exists())
            self.assertFalse(list(runtime.glob('ready.pending.*')))
            for name in ('run-pid', 'log.pipe', 'ready'):
                self.assertFalse((runtime/name).exists(), name)
            self.assertEqual(self.server(), '127.0.0.1#1053')
            self.dns('restore')
            self.assertEqual(self.server(), '192.0.2.53')
        finally:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.communicate(timeout=5)

    def test_legacy_term_during_publication(self):
        self.legacy_term_during_dns(True)

    def test_legacy_term_before_dns_cleanup(self):
        self.legacy_term_during_dns(False)

    def native_deadline(self, publish, opening=False):
        # The worker can finish both stages of DNS publication between
        # ready() and the drain. Use the final timer tick, without real waits.
        self.fixture()
        self.write('etc/obhod/settings.json', '{"backend":"native","options":{"manageDns":false}}')
        self.write('etc/config/obhod', "config obhod 'main'\n option enabled '0'\n")
        owner = str(os.getpid()) if publish else '2147483647'
        self.write('etc/init.d/obhod', '''#!/bin/sh
d=/var/run/obhod
case "$1" in
 start) BEGIN_WORKER > "$d/run-pid"; : > /tmp/launched ;;
 stop)
    [ -f /tmp/launched ] || exit 0
    : > /tmp/drain
    [ ! -f "$d/ready" ] || exit 1
    # A late Native respawn must not be able to publish during this stop.
    if ucode -e 'import { fdopen } from "fs"; if (!fdopen(7, "a").lock("xn")) exit(1);' 7>/var/lock/obhod-native-dns.guard; then
        : > /tmp/unlocked
    fi ;;
 *) exit 1 ;;
esac
'''.replace('BEGIN_WORKER', ':' if opening else 'echo ' + owner))
        control = self.lab / 'usr/libexec/obhod/control'
        source = control.read_text()
        boundary = 'if [ -s "$RUN/bootstrap-error" ]; then'
        self.assertEqual(source.count(boundary), 1)
        hook = '''[ "$turn" = 45 ] || exit 81
: > /tmp/deadline
'''
        if opening:
            # begin-worker writes run-pid with writefile(). The marker may
            # exist before its content becomes visible to the controller.
            hook += 'echo ' + owner + ' > "$RUN/run-pid"\n'
        if publish:
            hook += '''publish_now() {
    ucode -e 'import { fdopen } from "fs"; if (!fdopen(7, "a").lock("xn")) exit(1);' &&
        /usr/libexec/obhod/dns ready WORKER 7>&-
}
publish_now 7>/var/lock/obhod-native-dns.guard || exit 82
: > /tmp/published
'''.replace('WORKER', owner)
        control.write_text(source.replace(boundary, hook + boundary))
        result = self.run_in('/bin/sh', '-c', '''
turn=0
sleep() { turn=$((turn + 1)); }
set -- start
. /usr/libexec/obhod/control
''')
        self.assertTrue((self.lab / 'tmp/deadline').exists(), result.stderr)
        self.assertEqual((self.lab / 'tmp/published').exists(), publish, result.stderr)
        self.assertEqual((self.lab / 'tmp/drain').exists(), not publish)
        self.assertFalse((self.lab / 'tmp/unlocked').exists())
        self.assertEqual(result.returncode, 0 if publish else 1, result.stderr)
        self.assertEqual((self.lab / 'var/run/obhod/ready').exists(), publish)
        self.assertEqual(self.run_in('/sbin/uci', 'get', 'obhod.main.enabled').stdout.strip(),
                         '1' if publish else '0')

    def test_native_deadline_preserves_committed_publication(self):
        self.native_deadline(True)

    def test_native_deadline_drains_unready_worker_under_lock(self):
        self.native_deadline(False)

    def test_native_deadline_guards_partial_worker_marker(self):
        self.native_deadline(False, opening=True)

    def test_legacy_deadline_does_not_stop_a_committed_start(self):
        # The final status read missed ready. Before control can get the DNS
        # lock for rollback, the original worker commits its pending rename.
        self.fixture()
        self.write('etc/obhod/settings.json', '{"options":{"manageDns":false}}')
        self.write('etc/config/obhod', "config obhod 'main'\n option enabled '0'\n")
        self.write('etc/init.d/obhod', '''#!/bin/sh
d=/var/run/obhod
case "$1" in
 start)
    echo WORKER > "$d/run-pid"
    : > "$d/ready.pending.WORKER"
    mkfifo "$d/log.pipe" ;;
 stop)
    [ ! -f "$d/ready" ] || { : > /tmp/unwanted-stop; exit 1; } ;;
 *) exit 1 ;;
esac
'''.replace('WORKER', str(os.getpid())))
        dns = self.lab / 'usr/libexec/obhod/dns'
        dns.rename(dns.with_name('dns-real'))
        self.write('usr/libexec/obhod/dns', '''#!/bin/sh
if [ -f /tmp/deadline ]; then
    rm /tmp/deadline
    /usr/libexec/obhod/dns-real ready WORKER pending || exit 1
    : > /tmp/published
fi
exec /usr/libexec/obhod/dns-real "$@"
'''.replace('WORKER', str(os.getpid())))
        result = self.run_in('/bin/sh', '-c', '''
turn=0
sleep() {
    turn=$((turn + 1))
    [ "$turn" != 45 ] || : > /tmp/deadline
}
set -- start
. /usr/libexec/obhod/control
''')
        self.assertTrue((self.lab / 'tmp/published').exists(), result.stderr)
        self.assertFalse((self.lab / 'tmp/unwanted-stop').exists())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.lab / 'var/run/obhod/ready').exists())
        self.assertEqual(self.run_in('/sbin/uci', 'get', 'obhod.main.enabled').stdout.strip(), '1')

    def test_legacy_deadline_rejects_late_or_unrelated_publication(self):
        self.fixture()
        self.write('etc/obhod/settings.json', '{"options":{"manageDns":false}}')
        worker = str(os.getpid())
        runtime = self.lab / 'var/run/obhod'
        self.write('var/run/obhod/run-pid', worker + '\n')
        token = self.write('var/run/obhod/ready.pending.' + worker, '')
        other = self.write('var/run/obhod/ready.pending.2147483647', '')
        self.dns('settle-start', '2147483647', code=1)
        self.assertTrue(token.exists())
        self.assertTrue(other.exists())
        self.dns('settle-start', worker, code=1)
        self.assertFalse(token.exists())
        self.dns('ready', worker, 'pending', code=1)
        self.assertFalse((runtime / 'ready').exists())
        self.assertTrue(other.exists())
        self.write('var/run/obhod/ready', '')
        self.dns('settle-start', '2147483647', code=1)
        self.assertTrue((runtime / 'ready').exists())

    def test_legacy_ready_requires_progress_and_bounds_the_extension(self):
        self.fixture()
        runtime = self.lab/'var/run/obhod'
        def check(ticks, success=False):
            (runtime/'ready').unlink(missing_ok=True)
            # Count the real loop without waiting wall seconds. No shorter
            # deadlines or test-only branches in the production worker.
            r = self.run_in('/bin/sh', '-c', '''
turn=0
sleep() {
    turn=$((turn+1))
    echo "$turn" > /tmp/turn
    if [ "$turn" = 30 ] && [ "$publish" = yes ]; then : > /var/run/obhod/ready; fi
}
publish=$1
set -- ready
. /usr/libexec/obhod/control
''', '_', 'yes' if success else 'no')
            self.assertEqual(r.returncode, 0 if success else 1, r.stderr)
            self.assertEqual(int((self.lab/'tmp/turn').read_text()), ticks)
        worker = str(os.getpid())
        self.write('var/run/obhod/run-pid', worker + '\n')
        check(25)
        self.write('var/run/obhod/ready.pending.' + worker, '')
        check(25)
        os.mkfifo(runtime/'log.pipe')
        check(30, True)
        check(45)
        (runtime/'log.pipe').unlink()
        self.write('etc/obhod/dns-backup.json', '{}')
        check(30, True)
        self.write('var/run/obhod/run-pid', '2147483647\n')
        self.write('var/run/obhod/ready.pending.2147483647', '')
        check(25)
        self.write('etc/obhod/settings.json', '{"backend":"native"}')
        check(45)

    def test_stop_retires_only_a_confirmed_dead_worker(self):
        self.fixture()
        self.write('etc/init.d/obhod', '#!/bin/sh\nexit 0\n')
        dead = '2147483647'
        runtime = self.lab/'var/run/obhod'
        marker = self.write('var/run/obhod/run-pid', dead + '\n')
        ready = self.write('var/run/obhod/ready', '')
        token = self.write('var/run/obhod/ready.pending.' + dead, '')
        other = self.write('var/run/obhod/ready.pending.42', '')
        pipe = runtime/'log.pipe'
        os.mkfifo(pipe)
        result = self.run_in('/usr/libexec/obhod/control', 'stop')
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in (ready, marker, token, pipe):
            self.assertFalse(name.exists(), name)
        self.assertTrue(other.is_file())
        self.assertEqual(self.server(), '192.0.2.53')
        owner = str(os.getpid())
        self.write('var/run/obhod/run-pid', owner + '\n')
        self.write('var/run/obhod/ready', '')
        os.mkfifo(pipe)
        for expected in (dead, owner):
            r = self.run_in('/usr/bin/ucode', '/usr/libexec/obhod/operation.uc', 'retire-worker', expected)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(marker.read_text().strip(), owner)
            self.assertTrue(ready.exists() and pipe.is_fifo())
        self.write('var/run/obhod/run-pid', dead + '\n')
        self.write('var/run/obhod/log.pipe', 'not a fifo')
        self.write('var/run/obhod/ready', '')
        r = self.run_in('/usr/bin/ucode', '/usr/libexec/obhod/operation.uc', 'retire-worker', dead)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(marker.exists())
        self.assertEqual(pipe.read_text(), 'not a fifo')

    def test_watchdog_fast_path_defers_uncertain_state_to_dns(self):
        self.fixture()
        self.write('usr/libexec/obhod/dns', '''#!/bin/sh
echo "$1 $2" >> /tmp/ticks
exit 4
''')
        owner = os.getpid()
        for change in ('echo "1 (owner) Z 1" > /proc/$worker/stat',
                       'echo "dns-watch.new $$" > /var/run/obhod/dns-watch',
                       'rm /var/run/obhod/ready', 'rm /var/run/obhod/run-pid'):
            self.write('var/run/obhod/ready', '')
            self.write('var/run/obhod/run-pid', str(owner) + '\n')
            self.write(f'proc/{owner}/stat', f'{owner} (test ) owner) S 1 2 3 4\n')
            self.write('tmp/ticks', '')
            r = self.run_in('/bin/sh', '-c', '''
worker=$1
turn=0
sleep() {
    turn=$((turn+1))
    echo "$turn" > /tmp/turn
    if [ "$turn" -eq 4 ]; then ''' + change + '''; fi
    [ "$turn" -le 4 ] || exit 10
}
echo "dns-watch.test $$" > /var/run/obhod/dns-watch
set -- dns-watch dns-watch.test
. /usr/libexec/obhod/control
''', '_', str(owner))
            (self.lab/'var/run/obhod/dns-watch').unlink(missing_ok=True)
            self.assertEqual(r.returncode, 0, (change, r.stderr))
            self.assertEqual((self.lab/'tmp/turn').read_text(), '4\n', change)
            self.assertEqual((self.lab/'tmp/ticks').read_text(), 'watch-tick dns-watch.test\n', change)

    def test_legacy_diagnostics_are_manual_and_fixed_route_needs_no_probe(self):
        self.fixture()
        result = self.run_in('/usr/libexec/obhod/monitor', '99999999')
        self.assertEqual(result.returncode, 2)
        active = {'profile': {'routing': {'activeTunnelId': 'a'},
                              'tunnels': [{'id':'a', 'name':'Server A'}]}}
        self.write('var/run/obhod/active-route.json', json.dumps(active))
        reply = audit.Audit.rpc(self, 'status')
        self.assertEqual(reply['routeName'], 'Server A')
        self.assertFalse(reply['routeKnown'])
        self.assertFalse(reply['routeDelay'])
        active['profile']['routing']['failoverEnabled'] = True
        self.write('var/run/obhod/active-route.json', json.dumps(active))
        self.assertFalse(audit.Audit.rpc(self, 'status')['routeName'])
        self.assertFalse((self.lab/'var/run/obhod/telemetry.json').exists())

    def test_status_during_start_with_missing_or_changing_telemetry(self):
        self.fixture()
        self.write('var/run/obhod/job-message', '  запуск\nвторая строка  \n\n')
        self.write('var/run/obhod/job-action', 'start\n')
        self.write('var/run/obhod/job-state', 'running\n')
        op = audit.Audit.op(self, 'acquire', 'job', '', str(os.getpid()))
        self.assertEqual(op.returncode, 0, op.stderr)
        for value, known, ok, delay in [
            (None, False, False, ''),
            ('{', False, False, ''),
            ('{"route":{"delay":0,"failedAt":0}}', True, False, '0'),
            ('{"route":{"delay":77,"checkedAt":5,"failedAt":6}}', True, False, '77'),
            ('{"route":{"delay":77,"checkedAt":7,"failedAt":6}}', True, True, '77'),
            ('{"known":true,"ok":false,"delay":50}', True, False, '50'),
        ]:
            with self.subTest(telemetry=value):
                if value is not None:
                    self.write('var/run/obhod/telemetry.json', value)
                response = audit.Audit.rpc(self, 'status')
                self.assertIs(response['jobBusy'], True)
                self.assertIs(response['applyBusy'], False)
                self.assertEqual(response['jobMessage'], '  запуск\nвторая строка  ')
                self.assertEqual((response['jobAction'], response['jobState']), ('start', 'running'))
                self.assertIs(response['routeKnown'], known)
                self.assertIs(response['routeOk'], ok)
                self.assertEqual(response['routeDelay'], delay)

    def test_status_describes_local_state_and_updates_without_optional_files(self):
        self.fixture()
        self.write('etc/obhod/settings.json', json.dumps({
            'backend': 'sing-box', 'nativeRevision': 'one', 'nativePending': 'two',
            'subscriptionRevision': 'three',
        }))
        self.write('usr/bin/sing-box', r"""#!/bin/sh
case "$1" in
 version) printf 'sing-box version stub\nTags: with_wireguard\n' ;;
 obhod-capabilities) echo dns-pool-v1 ;;
 *) exit 1 ;;
esac
""")
        self.write('usr/share/obhod/version', '0.1.21.12\n')
        run = 'var/run/obhod/'
        self.write(run + 'subscription-pending', '')
        self.write(run + 'update-release.json', '{"version":"new","available":true}')
        self.write(run + 'bootstrap-error', 'bootstrap\n')

        def check(**fields):
            status = audit.Audit.rpc(self, 'status')
            for key, wanted in fields.items():
                self.assertIs(type(status[key]), type(wanted), key)
                self.assertEqual(status[key], wanted, key)

        for lock in ('core', 'update'):
            acquired = audit.Audit.op(self, 'acquire', lock, '', os.getpid())
            self.assertEqual(acquired.returncode, 0, acquired.stderr)
            check(coreBusy=lock == 'core', updateBusy=lock == 'update')
            released = audit.Audit.op(self, 'release', lock, acquired.stdout.strip(), os.getpid(), 'done')
            self.assertEqual(released.returncode, 0, released.stderr)
        check(running=False, configured=True, backend='sing-box', version='sing-box version stub',
              wireguard=True, nativeRevision='one', nativePending='two', subscriptionRevision='three',
              subscriptionPending=True, updateAvailable=True, availableVersion='new',
              updateBusy=False, coreBusy=False, dnsPoolNative=True, error='')
        self.write(run + 'ready', '')
        self.write(run + 'update-release.json', '{"version":"0.1.21.12","available":true}')
        check(running=True, updateAvailable=False, error='bootstrap')
        self.write(run + 'error', '  one\ntwo  \n')
        self.write(run + 'update-release.json', '{"version":')
        (self.lab / (run + 'subscription-pending')).unlink()
        (self.lab / 'etc/obhod/settings.json').unlink()
        check(configured=False, subscriptionRevision='', nativePending='', nativeRevision='',
              subscriptionPending=False, updateAvailable=False, availableVersion='',
              updateBusy=False, coreBusy=False, error='  one\ntwo  ')

    def native_status_during_recovery(self, busy=None, locked=False):
        self.fixture()
        self.write('etc/obhod/settings.json', '{"backend":"native"}')
        self.write('var/run/obhod/ready', '')
        if locked:
            self.write('tmp/locked', '')
        if busy:
            lease = audit.Audit.op(self, 'acquire', busy, '', os.getpid())
            self.assertEqual(lease.returncode, 0, lease.stderr)
        # Fast status may still see operation 9 while the writer prepares
        # operation 10. A barrier waits for that writer, never for success.
        self.write('usr/bin/obhod-core', '''#!/bin/sh
case "$1" in
 capabilities) echo '{"ipc":1,"schema":1,"version":"test"}' ;;
 status)
  echo "$*" >> /tmp/status-requests
  if [ "$2" = -settled ] && [ ! -f /tmp/locked ]; then
   echo '{"pid":9,"operation":10,"result":"reconciled"}'
  else
   echo '{"pid":9,"operation":9,"result":"error","error":{"code":"firewall_failed"},"networkPending":true}'
  fi ;;
 *) exit 1 ;;
esac
''')
        result = audit.Audit.rpc(self, 'status')
        reply = json.loads(result['nativeStatus'])
        self.assertTrue(result['running'])
        self.assertEqual(result['applyBusy'], busy == 'apply')
        self.assertEqual(result['jobBusy'], busy == 'job')
        self.assertEqual(reply['operation'], 9 if busy or locked else 10)
        self.assertEqual(bool(reply.get('networkPending')), bool(busy or locked))
        self.assertEqual((self.lab/'tmp/status-requests').read_text().splitlines(),
                         ['status' if busy else 'status -settled'])

    def test_native_status_idle_waits_for_writer(self):
        self.native_status_during_recovery()

    def test_native_status_preserves_firewall_error(self):
        self.native_status_during_recovery(locked=True)

    def test_native_status_during_apply_stays_responsive(self):
        self.native_status_during_recovery(busy='apply')

    def test_native_status_during_job_stays_responsive(self):
        self.native_status_during_recovery(busy='job')

    def test_status_uses_confirmed_native_route_while_pending(self):
        self.fixture()
        self.write('etc/obhod/settings.json', '{"backend":"native","nativePending":"r2"}')
        self.write('etc/obhod/native-confirmed.json',
                   '{"profile":{"tunnels":[{"name":"узел A","id":"a"}]}}')
        self.write('var/run/obhod/ready', '')
        self.write('var/run/obhod/telemetry.json', '{"route":{"name":"stale"}}')
        self.write('usr/bin/obhod-core', '''#!/bin/sh
case "$1" in
 capabilities) echo '{"ipc":1,"schema":1,"version":"test"}' ;;
 status) echo '{"pending":true,"groups":{"obhod-manual":{"selected":"a","delayMs":{"a":9},"checkedAt":7}}}' ;;
 *) exit 1 ;;
esac
''')
        status = audit.Audit.rpc(self, 'status')
        self.assertIs(status['running'], True)
        self.assertEqual(status['nativePending'], 'r2')
        self.assertEqual(status['routeName'], 'узел A')
        self.assertEqual(status['routeDelay'], '9')
        self.assertIs(status['routeOk'], True)
        self.assertIs(status['routeKnown'], True)

    def test_legacy_bootstrap_failure_leaves_no_log_reader(self):
        self.fixture()
        self.write('proc/net/tcp', '')
        self.write('var/run/obhod/bootstrap.json', '{"inbounds":[]}')
        self.write('usr/bin/sing-box', '#!/bin/sh\ntouch /tmp/started\nexit 1\n')
        process = subprocess.Popen(['chroot', str(self.lab), '/usr/libexec/obhod/run'],
                                   start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        runtime = self.lab/'var/run/obhod'
        try:
            self.wait(lambda: (runtime/'error').is_file() or process.poll() is not None)
            self.assertIn('Bootstrap DoH', (runtime/'error').read_text())
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                self.fail('worker blocked after missing bootstrap, fifo=%s' % (runtime/'log.pipe').exists())
            self.assertEqual(process.returncode, 1)
            self.assertFalse((self.lab/'tmp/started').exists())
            for name in ['ready','log.pipe','run-pid']:
                self.assertFalse((runtime/name).exists(), name)
        finally:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.communicate(timeout=5)

    def test_control_replacement_keeps_original_backup_and_never_restarts_dnsmasq(self):
        self.fixture(); self.dns('apply')
        backup = (self.lab/'etc/obhod/dns-backup.json').read_bytes()
        self.write('etc/init.d/obhod', '''#!/bin/sh
case "$1" in
 stop)
  [ "$OBHOD_DNS_HANDOFF" = 1 ] || exit 1
  /usr/libexec/obhod/dns restore-unless-held || exit 1
  uci get dhcp.main.server >> /tmp/transitions
  rm -f /var/run/obhod/ready /var/run/obhod/run-pid;;
 start)
  echo $$ > /var/run/obhod/run-pid
  /usr/libexec/obhod/dns ready $$ || exit 1
  uci get dhcp.main.server >> /tmp/transitions;;
esac
''')
        r = self.run_in('/usr/libexec/obhod/control', 'start')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.lab/'tmp/transitions').read_text().splitlines(), ['127.0.0.1#1053'] * 2)
        self.assertEqual((self.lab/'etc/obhod/dns-backup.json').read_bytes(), backup)
        self.assertEqual((self.lab/'tmp/dns-restarts').read_text().splitlines(), ['restart'])
        self.dns('restore')
        self.assertEqual(self.server(), '192.0.2.53')

    def test_failed_restart_retains_enabled_intent_but_initial_start_rolls_back(self):
        self.fixture()
        self.write('etc/init.d/obhod', '#!/bin/sh\n[ "$1" != start ]\n')
        for initial in ['1', '0']:
            self.run_in('/sbin/uci', 'set', 'obhod.main.enabled=' + initial)
            self.run_in('/sbin/uci', 'commit', 'obhod')
            r = self.run_in('/usr/libexec/obhod/control', 'start')
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(self.run_in('/sbin/uci', 'get', 'obhod.main.enabled').stdout.strip(), initial)
        self.dns('restore')

    def test_worker_exit_and_respawn_keep_dns_then_explicit_stop_restores(self):
        self.fixture()
        self.write('proc/net/tcp', ' 0: 0100007F:041D 00000000:0000 0A \n 1: 0100007F:0483 00000000:0000 0A \n')
        self.write('usr/bin/sing-box', '#!/bin/sh\nexec sleep 60\n')
        self.write('usr/libexec/obhod/monitor', '#!/bin/sh\necho started >> /tmp/unsolicited\n')
        first = self.spawn_run()
        backup = (self.lab/'etc/obhod/dns-backup.json').read_bytes()
        first.terminate(); first.communicate(timeout=5)
        self.assertEqual(self.server(), '127.0.0.1#1053')
        second = self.spawn_run()
        self.assertEqual((self.lab/'etc/obhod/dns-backup.json').read_bytes(), backup)
        self.assertEqual((self.lab/'tmp/dns-restarts').read_text().splitlines(), ['restart'])
        # Explicit init stop restores before terminating the dependent listener.
        self.dns('restore')
        second.terminate(); second.communicate(timeout=5)
        self.assertFalse((self.lab/'tmp/unsolicited').exists())
        self.assertEqual(self.server(), '192.0.2.53')
        self.assertFalse((self.lab/'var/run/obhod/dns-watch').exists())

    def test_killed_worker_stays_closed_while_enabled_and_restores_after_failed_start(self):
        self.fixture(); self.dns('apply')
        # Shorten only the production watchdog's grace in this fixture.
        control = self.lab/'usr/libexec/obhod/control'
        control.write_text(control.read_text().replace('"$missing" -ge 45', '"$missing" -ge 2'))
        self.write('var/run/obhod/ready', '')
        dead = subprocess.Popen(['sleep', '60'])
        self.addCleanup(lambda: dead.poll() is not None or dead.kill())
        self.write('var/run/obhod/run-pid', str(dead.pid))
        self.dns('hold')
        dead.kill(); dead.wait()
        self.wait(lambda: (self.lab/'var/run/obhod/error').exists())
        self.assertEqual(self.server(), '127.0.0.1#1053')
        self.assertTrue((self.lab/'etc/obhod/dns-backup.json').exists())
        self.run_in('/sbin/uci', 'set', 'obhod.main.enabled=0')
        self.run_in('/sbin/uci', 'commit', 'obhod')

        def restored():
            # Removing the backup precedes the EXIT handler that drops the
            # watch marker. Check both under the transaction's own lock.
            with (self.lab/'var/lock/obhod-dns.guard').open('a') as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return False
                if (self.lab/'etc/obhod/dns-backup.json').exists():
                    return False
                self.assertFalse((self.lab/'var/run/obhod/dns-watch').exists())
                self.assertEqual(self.server(), '192.0.2.53')
                return True

        self.wait(restored)

    def failed_after_dns(self, enabled, fail_reload=False):
        self.fixture()
        self.run_in('/sbin/uci', 'set', 'obhod.main.enabled=' + enabled)
        self.run_in('/sbin/uci', 'commit', 'obhod')
        self.write('etc/init.d/obhod', '''#!/bin/sh
[ "$1" = start ] || exit 0
/usr/libexec/obhod/dns apply || exit 2
uci get dhcp.main.server > /tmp/during
[ ! -f /tmp/fail-restore ] || touch /tmp/fail-restart
exit 1
''')
        if fail_reload:
            self.write('tmp/fail-restore', '')
        r = self.run_in('/usr/libexec/obhod/control', 'start')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.lab/'tmp/during').read_text().strip(), '127.0.0.1#1053')
        self.assertEqual(self.run_in('/sbin/uci', 'get', 'obhod.main.enabled').stdout.strip(), enabled)

    def test_failed_initial_start_restores_dns_before_returning(self):
        self.failed_after_dns('0')
        self.assertEqual(self.server(), '192.0.2.53')
        self.assertFalse((self.lab/'etc/obhod/dns-backup.json').exists())
        self.assertFalse((self.lab/'var/run/obhod/dns-watch').exists())

    def test_failed_replacement_keeps_dns_closed(self):
        self.failed_after_dns('1')
        self.dns('failed-start', code=1)
        self.assertEqual(self.server(), '127.0.0.1#1053')
        self.assertTrue((self.lab/'etc/obhod/dns-backup.json').exists())
        self.assertTrue((self.lab/'var/run/obhod/dns-watch').exists())
        self.dns('restore')

    def test_failed_start_cannot_drain_a_ready_worker(self):
        self.fixture()
        self.run_in('/sbin/uci', 'set', 'obhod.main.enabled=0')
        self.run_in('/sbin/uci', 'commit', 'obhod')
        self.write('var/run/obhod/run-pid', str(os.getpid()))
        self.dns('ready', str(os.getpid()))
        self.dns('failed-start', code=1)
        self.assertEqual(self.server(), '127.0.0.1#1053')
        self.assertTrue((self.lab/'var/run/obhod/dns-watch').exists())
        self.dns('restore')

    def test_failed_initial_restore_preserves_watch_and_backup(self):
        self.failed_after_dns('0', fail_reload=True)
        self.assertEqual((self.lab/'tmp/dns-restarts').read_text().splitlines(), ['restart'] * 2)
        self.assertTrue((self.lab/'etc/obhod/dns-backup.json').exists())
        marker = self.lab/'var/run/obhod/dns-watch'
        token = marker.read_text().split()[0]
        (self.lab/'tmp/fail-restart').unlink()
        self.dns('watch-expire', token)
        self.assertEqual(self.server(), '192.0.2.53')
        self.assertFalse((self.lab/'etc/obhod/dns-backup.json').exists())
        self.assertFalse(marker.exists())

    def test_failed_start_grace_expires_and_retries_failed_dns_reload(self):
        self.fixture(); self.dns('apply'); self.dns('hold')
        token = (self.lab/'var/run/obhod/dns-watch').read_text().split()[0]
        self.dns('restore-unless-held')
        self.assertEqual(self.server(), '127.0.0.1#1053')
        self.run_in('/sbin/uci', 'set', 'obhod.main.enabled=0')
        self.run_in('/sbin/uci', 'commit', 'obhod')
        self.write('tmp/fail-restart', '')
        self.dns('watch-expire', token, code=1)
        self.assertTrue((self.lab/'etc/obhod/dns-backup.json').exists())
        self.assertTrue((self.lab/'var/run/obhod/dns-watch').exists())
        (self.lab/'tmp/fail-restart').unlink()
        self.dns('watch-expire', token)
        self.assertEqual(self.server(), '192.0.2.53')
        self.assertFalse((self.lab/'etc/obhod/dns-backup.json').exists())

    def test_expiry_checks_current_ready_and_rejects_replaced_token(self):
        self.fixture(); self.dns('hold')
        token = (self.lab/'var/run/obhod/dns-watch').read_text().split()[0]
        self.dns('watch-expire', token, code=5)
        self.assertTrue((self.lab/'var/run/obhod/error').exists())
        self.write('var/run/obhod/run-pid', str(os.getpid()))
        self.dns('ready', str(os.getpid()))
        self.assertFalse((self.lab/'var/run/obhod/error').exists())
        self.dns('watch-expire', token)
        self.assertEqual(self.server(), '127.0.0.1#1053')
        self.dns('watch-expire', 'dns-watch.stale', code=4)
        self.assertTrue((self.lab/'etc/obhod/dns-backup.json').exists())
        self.dns('restore')

    def test_dead_watchdog_marker_is_replaced_without_public_fallback(self):
        self.fixture(); self.dns('apply')
        self.write('var/run/obhod/dns-watch', 'dns-watch.stale 2147483647\n')
        self.dns('restore-unless-held')
        self.assertEqual(self.server(), '127.0.0.1#1053')
        self.assertNotIn('dns-watch.stale', (self.lab/'var/run/obhod/dns-watch').read_text())
        self.dns('restore')
        self.assertEqual(self.server(), '192.0.2.53')
        self.assertFalse((self.lab/'var/run/obhod/dns-watch').exists())

    def test_watchdog_drops_all_inherited_operation_and_procd_leases(self):
        self.fixture()
        r = self.run_in('/bin/sh', '-c', '''
exec 9>/var/lock/test-apply 1000>/var/lock/test-procd
flock 9; flock 1000
/usr/libexec/obhod/dns hold
''')
        self.assertEqual(r.returncode, 0, r.stderr)
        for name in ['test-apply', 'test-procd', 'obhod-dns.guard']:
            with (self.lab/'var/lock'/name).open('a') as lease:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.dns('restore')

    def test_real_rc_common_intercepts_before_procd_lock_and_serializes_restart(self):
        self.fixture()
        # Sourcing production procd.sh would require ubus/PID 1. This fixture
        # records exactly whether rc.common reached that source boundary.
        self.write('lib/functions/procd.sh', 'echo loaded > /tmp/procd-loaded\n')
        (self.lab/'etc/init.d/obhod').chmod(0o755)
        r = self.run_in('/usr/bin/ucode', '/usr/libexec/obhod/operation.uc', 'acquire', 'apply', '', str(os.getpid()))
        self.assertEqual(r.returncode, 0, r.stderr)
        for action in ['start', 'stop', 'restart', 'reload', 'boot', 'shutdown']:
            r = self.run_in('/etc/init.d/obhod', action)
            self.assertNotEqual(r.returncode, 0, action)
            self.assertFalse((self.lab/'tmp/procd-loaded').exists(), action)

    def test_real_rc_common_stop_drains_late_starting_apply_and_watchdog(self):
        self.fixture()
        self.write('proc/net/tcp', ' 0: 0100007F:041D 00000000:0000 0A \n 1: 0100007F:0483 00000000:0000 0A \n')
        self.write('usr/bin/sing-box', '#!/bin/sh\nexec sleep 60\n')
        self.write('usr/libexec/obhod/monitor', '#!/bin/sh\nexec sleep 60\n')
        first = self.spawn_run()
        (self.lab/'etc/init.d/obhod').chmod(0o755)
        # Exercise actual rc.common stop order. Inject a late ready/apply at
        # the native kill boundary, after stop_service's first restore.
        self.write('lib/functions/procd.sh', '''
procd_lock() { exec 1000>/var/lock/procd_obhod.lock; flock 1000; }
procd_kill() {
 pid=$(cat /var/run/obhod/run-pid)
 /usr/libexec/obhod/dns ready "$pid" || return 1
 kill "$pid"
}
''')
        reaper = threading.Thread(target=first.wait)
        reaper.start()
        r = self.run_in('/etc/init.d/obhod', 'stop')
        reaper.join(timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        first.communicate(timeout=5)
        self.assertEqual(self.server(), '192.0.2.53')
        self.assertFalse((self.lab/'var/run/obhod/dns-watch').exists())
        self.assertFalse((self.lab/'etc/obhod/dns-backup.json').exists())
        self.assertEqual(self.run_in('/sbin/uci', 'get', 'obhod.main.enabled').stdout.strip(), '0')


class RestartOpkg(Restart):
    manager = 'opkg'


if __name__ == '__main__':
    unittest.main(verbosity=2)
