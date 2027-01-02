#!/usr/bin/env python3
"""Isolated OpenWrt userspace tests. Run on Linux; no physical router is touched."""
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / '.tmp/openwrt-tools'
LAB = Path('/tmp/obhod-openwrt-lab')
APK = TOOLS / 'sbin/apk.static'
PACKAGES = Path(os.environ.get('OBHOD_TEST_PACKAGES', ROOT / 'release/openwrt'))
VERSION = (ROOT / 'openwrt/obhod/files/usr/share/obhod/version').read_text().strip()
PREVIOUS_VERSION = os.environ.get('OBHOD_TEST_PREVIOUS_APP', '0.1.19')
PREVIOUS_PACKAGES = Path(os.environ.get('OBHOD_TEST_PREVIOUS_PACKAGES', PACKAGES))
SOCKET_APK = Path(os.environ.get('OBHOD_TEST_SOCKET_APK', ROOT / '.tmp/dns-policy-tools/socket.apk'))
SOCKET_MODULE = Path(os.environ.get('OBHOD_TEST_SOCKET_MODULE', ROOT / '.tmp/dns-policy-tools/usr/lib/ucode/socket.so'))


def run(args, **kwargs):
    return subprocess.run([str(value) for value in args], text=True, capture_output=True, **kwargs)


def inside(*args, **kwargs):
    result = run(['chroot', LAB, *args], **kwargs)
    assert result.returncode == 0, f'{args}: {result.stdout} {result.stderr}'
    return result.stdout.strip()


def checked_download(url, target, checksum):
    if not target.exists():
        with urllib.request.urlopen(url, timeout=60) as response:
            target.write_bytes(response.read())
    assert hashlib.sha256(target.read_bytes()).hexdigest() == checksum, f'Checksum mismatch: {target}'


def prepare():
    TOOLS.mkdir(parents=True, exist_ok=True)
    rootfs = TOOLS / 'rootfs.tar.gz'
    checked_download('https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-rootfs.tar.gz',
                     rootfs, '55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4')
    LAB.mkdir(exist_ok=True)
    # Only disposable test directories can be reset, never a router or host root.
    assert LAB.resolve().parent == Path('/tmp') and LAB.name.startswith('obhod-openwrt-lab-')
    shutil.rmtree(LAB)
    LAB.mkdir()
    run(['tar', '-xzf', rootfs, '-C', LAB], check=True)
    # The Electron regression test can exercise the real class loader without
    # vendoring or shipping LuCI's code in our own packages.
    shutil.copyfile(LAB/'www/luci-static/resources/luci.js', TOOLS/'luci-25.12.6.js')
    shutil.copyfile(LAB/'www/luci-static/bootstrap/cascade.css', TOOLS/'luci-bootstrap-25.12.6.css')
    inside('/bin/mkdir', '-p', '/var/lock', '/var/run/obhod')
    # Package installation is real; virtual dependencies avoid changing the host.
    with tempfile.TemporaryDirectory(prefix='obhod-testdeps-') as temporary:
        stage = Path(temporary) / 'root'
        stage.mkdir()
        deps = ['sing-box', 'firewall4', 'kmod-tun', 'kmod-nft-tproxy', 'kmod-nft-queue',
                'uclient-fetch', 'ca-bundle', 'jshn', 'jsonfilter', 'rpcd', 'rpcd-mod-file', 'luci-base', 'libc', 'ucode', 'ucode-mod-fs']
        artifact = LAB / 'tmp/testdeps.apk'
        result = run([APK, 'mkpkg', '--info', 'name:obhod-testdeps', '--info', 'version:1-r1',
                      '--info', 'arch:noarch', '--info', 'provides:' + ' '.join(deps), '--files', stage, '--output', artifact])
        assert result.returncode == 0, result.stderr
    for file in PACKAGES.glob('*.apk'):
        shutil.copyfile(file, LAB / 'tmp' / file.name)
    # Keep the official tools, but isolate the package database from rootfs world constraints.
    (LAB / 'etc/apk/world').write_text('')
    database = LAB / 'lib/apk/db'
    if database.exists():
        shutil.rmtree(database)
    inside('/usr/bin/apk', '--initdb', '--no-network', '--no-scripts', 'add', '--allow-untrusted', '/tmp/testdeps.apk')
    # Existing offline updaters cannot fetch a new optional runtime component.
    inside('/usr/bin/apk', '--no-network', '--no-scripts', 'add', '--allow-untrusted',
           f'/tmp/obhod-{VERSION}-r1.apk', f'/tmp/luci-app-obhod-{VERSION}-r1.apk')
    assert not (LAB / 'usr/lib/ucode/socket.so').exists()
    assert SOCKET_APK.is_file(), 'Set OBHOD_TEST_SOCKET_APK to the cached official ucode-mod-socket APK'
    shutil.copyfile(SOCKET_APK, LAB / 'tmp/socket.apk')
    inside('/usr/bin/apk', '--no-network', '--no-scripts', 'add', '--allow-untrusted', '/tmp/socket.apk')
    inside('/usr/bin/ucode', '-e', 'import * as socket from "socket"; if (type(socket.connect) != "function") exit(1);')
    assert (LAB / 'www/luci-static/resources/view/obhod/overview.js').exists()
    assert (LAB / 'www/luci-static/resources/obhod/overview.css').exists()
    assert (LAB / 'etc/obhod').stat().st_mode & 0o777 == 0o700
    assert not (LAB / 'etc/obhod/settings.json').exists()
    assert inside('/sbin/uci', '-q', 'get', 'obhod.main.enabled') == '0'
    print('PASS: real OpenWrt APK installation without optional socket, native socket import, payload, permissions and disabled defaults')


def subscription_tests():
    script = '/usr/libexec/obhod/subscription.uc'
    random_uuid = LAB / 'proc/sys/kernel/random/uuid'
    mock_random_uuid = not random_uuid.exists()
    if mock_random_uuid:
        random_uuid.parent.mkdir(parents=True, exist_ok=True)
        random_uuid.write_text('55555555-5555-4555-8555-555555555555\n')
    fixtures = [
        'vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443?security=tls#%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80%201',
        'vless://22222222-2222-4222-8222-222222222222@192.0.2.2:443?security=tls#Server%202',
        'vless://33333333-3333-4333-8333-333333333333@192.0.2.3:443?security=tls&type=ws&path=%2Fservice#Server%203',
    ]
    saved = run(['node', '-e', """
const {parseProxyUri} = require('./shared/profile');
const {defaultRouterProfile, generateRouterConfig} = require('./openwrt/lib/config');
const [first, second] = JSON.parse(process.argv[1]).map(x => parseProxyUri(x));
const manual = parseProxyUri('socks5://192.0.2.4:1080#Manual');
const profile = defaultRouterProfile();
profile.tunnels = [manual, first, second];
Object.assign(profile.routing, {activeTunnelId:first.id, failoverEnabled:true, failoverTunnelIds:[first.id, second.id]});
profile.routing.localLists = [{id:'example',domains:['www.example.com']}];
const options = {};
console.log(JSON.stringify({version:1,profile,options,config:generateRouterConfig(profile,options),
  subscription:{url:'https://provider.example/list',tunnelIds:[first.id, second.id]}}));
""", json.dumps(fixtures)], cwd=ROOT, check=True).stdout
    state = LAB / 'tmp/subscription-settings.json'
    body = LAB / 'tmp/subscription-feed'
    state.write_text(saved)
    initial = json.loads(saved)
    old_ids = initial['subscription']['tunnelIds']
    body.write_bytes(base64.urlsafe_b64encode(('\r\n'.join([fixtures[1], fixtures[0], fixtures[1]])).encode()).rstrip(b'='))
    args = (script, 'refresh', '/tmp/subscription-settings.json', '/tmp/subscription-feed')
    original = json.loads(inside('/usr/bin/ucode', *args))
    assert original == initial, 'A reordered, duplicate feed must not restart the tunnel'
    rotated = fixtures[0].replace('11111111-1111-4111-8111-111111111111', '44444444-4444-4444-8444-444444444444')
    body.write_text('\n'.join([fixtures[2], rotated]))
    changed = json.loads(inside('/usr/bin/ucode', *args))
    profiles = {t['id']: t for t in changed['profile']['tunnels']}
    assert profiles[old_ids[0]]['uuid'].startswith('44444444')
    assert profiles[old_ids[0]]['name'] == 'Сервер 1'
    assert old_ids[1] not in profiles and initial['profile']['tunnels'][0] == changed['profile']['tunnels'][0]
    assert changed['profile']['routing']['activeTunnelId'] == old_ids[0]
    new_id = changed['subscription']['tunnelIds'][1]
    assert changed['profile']['routing']['failoverTunnelIds'] == [old_ids[0], new_id]
    outbounds = {o['tag']: o for o in changed['config']['outbounds']}
    assert outbounds['proxy']['outbounds'] == ['tunnel-' + old_ids[0], 'tunnel-' + new_id]
    assert outbounds['tunnel-' + new_id]['transport'] == {'type': 'ws', 'path': '/service'}
    state.write_text(json.dumps(changed))
    body.write_text(rotated)
    single = json.loads(inside('/usr/bin/ucode', *args))
    assert not single['profile']['routing']['failoverEnabled']
    assert single['subscription']['pendingAutoGroup'] == 'all'
    assert any(r.get('outbound') == 'tunnel-' + old_ids[0] for r in single['config']['route']['rules'])
    assert all(s.get('detour') != 'proxy' for s in single['config']['dns']['servers'])
    state.write_text(json.dumps(single))
    assert json.loads(inside('/usr/bin/ucode', *args)) == single
    body.write_text('\n'.join([rotated, fixtures[2]]))
    restored = json.loads(inside('/usr/bin/ucode', *args))
    assert restored['profile']['routing']['failoverEnabled']
    assert 'pendingAutoGroup' not in restored['subscription']
    assert any(r.get('outbound') == 'proxy' for r in restored['config']['route']['rules'])
    assert {o['type'] for o in restored['config']['outbounds']} == {'direct', 'vless', 'urltest'}
    state.write_text(json.dumps(changed))
    for invalid in ['', 'not-a-subscription', rotated + '\nvmess://invalid']:
        body.write_text(invalid)
        result = run(['chroot', LAB, '/usr/bin/ucode', *args])
        assert result.returncode != 0 and not result.stdout, 'Invalid feeds must never produce settings'
        assert json.loads(state.read_text()) == changed
    if mock_random_uuid:
        random_uuid.unlink()
    print('PASS: managed VLESS refresh preserves matching IDs, prunes stale routes and rejects invalid feeds')
    subscription_schedule_tests(initial, fixtures)


def subscription_schedule_tests(initial, fixtures):
    base = '/usr/libexec/obhod'
    rpc = '/usr/libexec/rpcd/obhod'
    run_dir = LAB / 'var/run/obhod'
    state = LAB / 'etc/obhod/settings.json'
    clock = run_dir / 'subscription-next'
    body = LAB / 'tmp/scheduled-feed'
    fetches = LAB / 'tmp/scheduled-fetches'
    starts = LAB / 'tmp/scheduled-starts'
    uuid = LAB / 'proc/sys/kernel/random/uuid'
    scripts = {
        'bin/sleep': '''#!/bin/sh
[ "$1" != 60 ] || set -- 1
exec /bin/busybox sleep "$@"
''',
        'bin/ubus': CORE_WORKER_TRANSPORT.replace(
            "if [ \"$1 $2 $3\" = 'call service set' ]; then",
            """if [ "$1 $2 $3" = 'call service set' ]; then
 if [ "$(jsonfilter -s "$4" -e '@.name')" = obhod-subscriptions ]; then
  printf '%s\\n' "$4" > /tmp/subscription-service
  echo '{}'
  exit 0
 fi"""),
        'usr/bin/curl': '''#!/bin/sh
echo fetch >> /tmp/scheduled-fetches
while [ "$#" -gt 0 ]; do
    [ "$1" != --output ] || { cp /tmp/scheduled-feed "$2"; exit $?; }
    shift
done
exit 1
''',
        'usr/bin/sing-box': '#!/bin/sh\n[ "$1" = check ]\n',
        'usr/libexec/obhod/control': '''#!/bin/sh
[ "$1" = start ] || exit 1
echo start >> /tmp/scheduled-starts
if [ -f /tmp/subscription-reject-start ]; then
    rm /tmp/subscription-reject-start
    rm -f /var/run/obhod/ready
    exit 1
fi
touch /var/run/obhod/ready
'''
    }
    initial_uuid = '66666666-6666-4666-8666-666666666666'
    next_uuid = '77777777-7777-4777-8777-777777777777'
    def due():
        clock.write_text('0\n')

    def wait_for_refresh(expect):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if int(clock.read_text().strip() or 0) > 0 and not (LAB / 'var/lock/obhod-job.lock').exists():
                break
            time.sleep(.05)
        else:
            raise AssertionError('Scheduled job did not finish')
        assert (run_dir / 'subscription-state').read_text().strip() == expect

    def tick(expect):
        due()
        inside(base + '/subscription-refresh', 'tick')
        wait_for_refresh(expect)

    with tempfile.TemporaryDirectory(prefix='subscription-tools-', dir=LAB/'tmp') as saved_tools:
        saved_tools = Path(saved_tools)
        for index, (name, source) in enumerate(scripts.items()):
            executable = LAB / name
            if executable.exists() or executable.is_symlink():
                executable.rename(saved_tools / str(index))
            executable.write_text(source)
            executable.chmod(0o755)
        try:
            uuid.parent.mkdir(parents=True, exist_ok=True)
            uuid.write_text(initial_uuid + '\n')
            inside('/etc/init.d/obhod-subscriptions', 'start')
            registration = json.loads((LAB / 'tmp/subscription-service').read_text())
            instance, = registration['instances'].values()
            assert instance['command'] == [base + '/subscription-refresh', 'supervise']
            result = json.loads(inside(rpc, 'call', 'apply', input=json.dumps({'settings': json.dumps(initial)})))
            assert result['ok'] and result['subscriptionRevision'] == initial_uuid
            assert int(clock.read_text()) - time.time() > 21580
            inside(base + '/subscription-refresh', 'tick')
            assert not fetches.exists(), 'A newly saved subscription is already up to date'

            uuid.write_text(next_uuid + '\n')
            body.write_text('\n'.join([fixtures[0], fixtures[2]]))
            supervisor = subprocess.Popen(['chroot', LAB, base + '/subscription-refresh', 'supervise'])
            try:
                time.sleep(.3)
                assert supervisor.poll() is None
                assert not fetches.exists(), 'The supervisor honors a future deadline'
                due()
                wait_for_refresh('done')
            finally:
                supervisor.terminate()
                supervisor.wait(timeout=5)
            latest = json.loads(state.read_text())
            assert latest['subscriptionRevision'] == next_uuid
            assert latest['subscription']['tunnelIds'] == [initial['subscription']['tunnelIds'][0], next_uuid]
            assert not starts.exists(), 'Scheduled refresh must leave a disabled tunnel stopped'

            original = state.read_bytes()
            tick('done')
            assert state.read_bytes() == original
            body.write_text('')
            tick('error')
            assert state.read_bytes() == original
            assert 870 < int(clock.read_text()) - time.time() <= 900
            count = len(fetches.read_text().splitlines())
            inside(base + '/subscription-refresh', 'tick')
            assert len(fetches.read_text().splitlines()) == count

            uuid.write_text('88888888-8888-4888-8888-888888888888\n')
            inside('/sbin/uci', 'set', 'obhod.main.enabled=1')
            inside('/sbin/uci', 'commit', 'obhod')
            (run_dir / 'ready').touch()
            runtime_config = json.dumps(latest['config'])
            (run_dir / 'config.json').write_text(runtime_config)
            body.write_text(fixtures[1])
            tick('done')
            assert state.read_bytes() != original and (run_dir / 'ready').exists()
            assert not starts.exists(), 'An active connection must survive a changed feed without a restart'
            assert (run_dir / 'config.json').read_text() == runtime_config
            assert (run_dir / 'subscription-pending').exists()
            assert json.loads(state.read_text())['profile']['routing']['failoverEnabled'] is False
            assert json.loads((run_dir / 'active-route.json').read_text())['profile']['routing']['failoverEnabled'] is True

            proxies = LAB / 'tmp/subscription-proxies'
            tag = 'tunnel-' + latest['profile']['routing']['activeTunnelId']
            history_time = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            proxies.write_text(json.dumps({'proxies': {'proxy': {'now': tag}, tag: {'history': [{'time': history_time, 'delay': 212}]}}}))
            (LAB / 'tmp/subscription-delay').write_text('{}')
            assert inside('/usr/bin/ucode', base + '/inspect.uc', 'tag', '/tmp/subscription-proxies', 'diagnose') == ''
            telemetry = json.loads(inside('/usr/bin/ucode', base + '/inspect.uc', 'result',
                                         '/tmp/subscription-proxies', '/tmp/subscription-delay', 'diagnose'))
            route = telemetry['route']
            assert route['passiveGroup'] and route['delay'] == 212 and route['diagnosedAt'] is None

            (run_dir / 'telemetry.json').write_text(json.dumps({'route': {
                'name': 'Работающий сервер', 'delay': 212, 'checkedAt': 1000, 'receivedAt': 1001,
                'maxAge': 300, 'failedAt': None, 'historyUnavailable': False
            }}))
            status = json.loads(inside(rpc, 'call', 'status', input='{}'))
            assert status['routeName'] == 'Работающий сервер' and status['routeDelay'] == '212'
            assert status['routeKnown'] and status['routeOk'] and status['subscriptionPending']

            (run_dir / 'ready').unlink()
            body.write_text(fixtures[0])
            tick('done')
            assert not (run_dir / 'ready').exists() and not starts.exists()
            assert json.loads(state.read_text())['profile']['tunnels'][-1]['server'] == '192.0.2.1'
            (run_dir / 'ready').touch()

            profile = json.loads(state.read_text())
            profile['subscription'].update(autoUpdate=False, intervalHours=3)
            assert json.loads(inside(rpc, 'call', 'apply', input=json.dumps({'settings': json.dumps(profile)})))['ok']
            assert not clock.exists()
            count = len(fetches.read_text().splitlines())
            due()
            inside(base + '/subscription-refresh', 'tick')
            assert len(fetches.read_text().splitlines()) == count
            inside(base + '/subscription-refresh', '/tmp')
            assert len(fetches.read_text().splitlines()) == count + 1 and not clock.exists()
            assert (run_dir / 'subscription-checked').is_file()
            profile = json.loads(state.read_text())
            profile['subscription']['autoUpdate'] = True
            assert json.loads(inside(rpc, 'call', 'apply', input=json.dumps({'settings': json.dumps(profile)})))['ok']
            assert 10780 < int(clock.read_text()) - time.time() <= 10800
            assert not starts.exists(), 'Changing the schedule alone must not restart the tunnel'
            profile = json.loads(state.read_text())
            profile['subscription']['intervalHours'] = 0
            assert not json.loads(inside(rpc, 'call', 'apply', input=json.dumps({'settings': json.dumps(profile)})))['ok']
        finally:
            inside('/sbin/uci', 'set', 'obhod.main.enabled=0')
            inside('/sbin/uci', 'commit', 'obhod')
            for path in [state, uuid, run_dir/'ready', clock, run_dir/'subscription-message',
                         run_dir/'subscription-state', run_dir/'subscription-checked', run_dir/'job-action', run_dir/'job-message', run_dir/'job-state',
                         run_dir/'active-route.json', run_dir/'subscription-pending', run_dir/'telemetry.json', run_dir/'config.json']:
                path.unlink(missing_ok=True)
            for index, name in enumerate(scripts):
                (LAB / name).unlink()
                if (saved_tools / str(index)).exists() or (saved_tools / str(index)).is_symlink():
                    (saved_tools / str(index)).rename(LAB / name)
    print('PASS: scheduled refresh saves new servers without restarting, keeps the running route observable and retries failures')


def kernel_route_tests():
    """Use real ucode to upgrade old saved configs without changing their rules."""
    script = '/usr/libexec/obhod/kernel-route.uc'
    shutil.copyfile(ROOT/'openwrt/obhod/files/usr/libexec/obhod/kernel-route.uc', LAB/script.lstrip('/'))
    config = LAB/'tmp/kernel-config.json'
    for ipv6 in [False, True]:
        original = {'inbounds': [{'type': 'tun', 'strict_route': True, 'include_interface': ['br-lan']}],
                    'dns': {'servers': [{'type': 'fakeip', 'inet4_range': '198.18.0.0/15',
                        **({'inet6_range': '2001:2::/48'} if ipv6 else {})}]},
                    'route': {'rules': [
                        {'inbound': ['dns-in'], 'action': 'hijack-dns'},
                        {'ip_cidr': ['203.0.113.0/24'], 'action': 'route', 'outbound': 'proxy'},
                        {'rule_set': ['selected'], 'action': 'route', 'outbound': 'proxy'},
                        {'domain_suffix': ['selected.example'], 'action': 'route', 'outbound': 'proxy'},
                        {'action': 'sniff'}], 'rule_set': [{'type': 'remote', 'tag': 'selected'}]}}
        config.write_text(json.dumps(original))
        inside('/usr/bin/ucode', script, '/tmp/kernel-config.json')
        result = json.loads(config.read_text())
        assert result['route']['rules'] == original['route']['rules']
        assert result['inbounds'][0]['route_address_set'] == ['obhod-selected-addresses', 'selected']
        assert result['inbounds'][0]['strict_route'] is False
        assert result['inbounds'][0]['include_interface'] == ['br-lan', 'lo']
        assert result['route']['rule_set'][-1]['rules'] == [{'ip_cidr': [
            '198.18.0.0/15', *(['2001:2::/48'] if ipv6 else []), '203.0.113.0/24']}]
        inside('/usr/bin/ucode', script, '/tmp/kernel-config.json')
        assert json.loads(config.read_text()) == result
    config.unlink()
    print('PASS: runtime kernel selection, FakeIP/subnet/live-set union, IPv6 and idempotent legacy migration')


def dns_tests():
    # Stub only daemon restart; parsing and UCI writes use the real OpenWrt tools.
    (LAB / 'etc/init.d/dnsmasq').write_text('#!/bin/sh\nexit 0\n')
    (LAB / 'etc/init.d/dnsmasq').chmod(0o755)
    dhcp = LAB / 'etc/config/dhcp'
    initial = "config dnsmasq 'main'\n option noresolv '0'\n list server '9.9.9.9'\n list server '/corp.example/192.0.2.53'\n option domain 'lan'\n"
    dhcp.write_text(initial)
    inside('/sbin/uci', 'set', 'dhcp.main.domain=pending.example')
    inside('/usr/libexec/obhod/dns', 'apply')
    assert inside('/sbin/uci', 'get', 'dhcp.main.server') == '127.0.0.1#1053'
    assert inside('/sbin/uci', 'get', 'dhcp.main.noresolv') == '1'
    assert inside('/sbin/uci', 'get', 'dhcp.main.domain') == 'pending.example'
    assert 'pending.example' not in dhcp.read_text()
    inside('/usr/libexec/obhod/dns', 'apply')
    inside('/usr/libexec/obhod/dns', 'restore')
    assert inside('/sbin/uci', 'get', 'dhcp.main.server') == '9.9.9.9 /corp.example/192.0.2.53'
    assert inside('/sbin/uci', 'get', 'dhcp.main.noresolv') == '0'
    assert not (LAB / 'etc/obhod/dns-backup.json').exists()
    assert inside('/sbin/uci', 'changes', 'dhcp')
    inside('/sbin/uci', 'revert', 'dhcp')
    inside('/usr/libexec/obhod/dns', 'apply')
    inside('/sbin/uci', 'set', 'dhcp.main.server=8.8.8.8')
    inside('/sbin/uci', 'commit', 'dhcp')
    result = run(['chroot', LAB, '/usr/libexec/obhod/dns', 'restore'])
    assert result.returncode != 0
    assert inside('/sbin/uci', 'get', 'dhcp.main.server') == '8.8.8.8'
    assert (LAB / 'etc/obhod/dns-backup.json').exists()
    (LAB / 'etc/obhod/dns-backup.json').unlink()
    dhcp.write_text(initial + "config dnsmasq 'guest'\n option domain 'guest'\n")
    result = run(['chroot', LAB, '/usr/libexec/obhod/dns', 'apply'])
    assert result.returncode != 0
    assert not (LAB / 'etc/obhod/dns-backup.json').exists()
    print('PASS: DNS backup/restore, idempotency, external edits and multiple instances')
    settings = LAB / 'etc/obhod/settings.json'
    settings.write_text(json.dumps({'options': {'dnsMode': 'fakeip'}}))
    dhcp.write_text(initial + " option cachesize '150'\n")
    inside('/usr/libexec/obhod/dns', 'apply')
    assert inside('/sbin/uci', 'get', 'dhcp.main.cachesize') == '0'
    backup = json.loads((LAB / 'etc/obhod/dns-backup.json').read_text())
    assert backup['manageCache'] and backup['cachesize'] == '150'
    # A failed dnsmasq restart retains the durable backup, including cache size.
    (LAB / 'etc/init.d/dnsmasq').write_text('#!/bin/sh\nexit 1\n')
    assert run(['chroot', LAB, '/usr/libexec/obhod/dns', 'restore']).returncode != 0
    assert (LAB / 'etc/obhod/dns-backup.json').exists()
    assert inside('/sbin/uci', 'get', 'dhcp.main.cachesize') == '150'
    (LAB / 'etc/init.d/dnsmasq').write_text('#!/bin/sh\nexit 0\n')
    inside('/usr/libexec/obhod/dns', 'restore')
    assert not (LAB / 'etc/obhod/dns-backup.json').exists()
    assert inside('/sbin/uci', 'get', 'dhcp.main.server') == '9.9.9.9 /corp.example/192.0.2.53'
    # Retry an apply interrupted after making a backup but before committing.
    (LAB / 'etc/obhod/dns-backup.json').write_text(json.dumps(backup))
    inside('/usr/libexec/obhod/dns', 'apply')
    assert inside('/sbin/uci', 'get', 'dhcp.main.cachesize') == '0'
    inside('/usr/libexec/obhod/dns', 'restore')
    assert inside('/sbin/uci', 'get', 'dhcp.main.cachesize') == '150'
    settings.unlink()
    for manager, data in [
        ('apk', json.dumps([{'name':'sing-box-tiny','version':'1.13-r1','installed-size':31000000,'file-size':11000000}])),
        ('opkg', 'Package: sing-box-tiny\nVersion: 1.13-r1\nInstalled-Size: 31000000\nSize: 11000000\n\n')
    ]:
        (LAB / 'tmp/sizes').write_text(data)
        sizes = json.loads(inside('/usr/bin/ucode', '/usr/libexec/obhod/core-sizes.uc', manager, '/tmp/sizes'))
        assert sizes['lite']['installedBytes'] == 31000000 and sizes['lite']['downloadBytes'] == 11000000
        assert 'full' not in sizes
    print('PASS: FakeIP cache ownership, durable DNS restore retries, APK/opkg protocol size metadata')


def schema_tests():
    archive = TOOLS / 'sing-box-1.12.22-linux-amd64.tar.gz'
    checked_download('https://github.com/SagerNet/sing-box/releases/download/v1.12.22/sing-box-1.12.22-linux-amd64.tar.gz',
                     archive, '50a70a1b71064a7d8ef63737fbef2aa36c991d8dc1c54598b9513c2a15e25e9f')
    binary = TOOLS / 'sing-box-linux'
    with tarfile.open(archive) as package:
        member = next(item for item in package.getmembers() if item.name.endswith('/sing-box'))
        binary.write_bytes(package.extractfile(member).read())
    binary.chmod(0o755)
    config = ROOT / '.tmp/openwrt-config.json'
    result = run([binary, 'check', '-c', config])
    assert result.returncode == 0, result.stderr
    fake = json.loads((ROOT / '.tmp/openwrt-fakeip-config.json').read_text())
    fake_path = LAB / 'tmp/fakeip-schema.json'
    fake_path.write_text(json.dumps(fake))
    result = run([binary, 'check', '-c', fake_path])
    assert result.returncode == 0, result.stderr
    print('PASS: Linux sing-box 1.12.22 accepts full router config including nftables auto_redirect')
    # An old profile must run FakeIP even before its first save in the new LuCI.
    settings = LAB / 'etc/obhod/settings.json'
    settings.write_bytes((ROOT / '.tmp/openwrt-legacy-settings.json').read_bytes())
    original = settings.read_bytes()
    work = LAB / 'var/run/obhod'
    secret = '11111111-2222-4333-8444-555555555555'
    (work / 'controller-secret').write_text(secret)
    fake['experimental']['clash_api'] = {
        'external_controller': '127.0.0.1:2081', 'secret': secret, 'access_control_allow_origin': []}

    def graph(config):
        # References are by tag, and "final" is explicit. Migration appends the
        # bootstrap listener. Only its position among the servers may differ.
        dns = config['dns']
        assert dns['final'] == 'direct-dns'
        servers = dns['servers']
        bootstrap = [server for server in servers if server['tag'] == 'bootstrap-dns']
        assert bootstrap == [{'tag': 'bootstrap-dns', 'type': 'tcp', 'server': '127.0.0.1', 'server_port': 1155}]
        assert len({server['tag'] for server in servers}) == len(servers)
        return {**config, 'dns': {**dns, 'servers': [s for s in servers if s not in bootstrap]}}

    core = LAB / 'usr/bin/sing-box'
    assert not core.exists()
    shutil.copyfile(binary, core)
    core.chmod(0o755)

    def prepare_saved():
        saved = settings.read_bytes()
        # Run the installed pipeline including the kernel routes, DNS filter
        # and pool, then sing-box check on the actual configuration.
        inside('/usr/libexec/obhod/prepare-config', 'prepare', '/etc/obhod/settings.json', '/var/run/obhod')
        assert settings.read_bytes() == saved and (work / 'controller-secret').read_text() == secret
        inside('/usr/bin/sing-box', 'check', '-c', '/var/run/obhod/bootstrap.json')
        pool = json.loads((work / 'dns-pool-filter.json').read_text())
        assert pool == {'mode': 'filtered-fakeip', 'port': 1156, 'servers': [12065, 12066]}
        sidecar = json.loads((work / 'bootstrap.json').read_text())
        bootstrap = json.loads((work / 'dns-pool-bootstrap.json').read_text())
        ports = [inbound['listen_port'] for inbound in sidecar['inbounds']]
        assert ports and bootstrap == {'mode': 'fallback', 'port': 1155, 'servers': ports}
        actual = json.loads((work / 'config.json').read_text())
        assert graph(actual) == graph(fake)
        return actual, sidecar

    migrated, sidecar = prepare_saved()
    assert prepare_saved() == (migrated, sidecar)
    # A new saved configuration is idempotent and retains its RAM cache.
    data = json.loads(original)
    data['options']['dnsMode'] = 'fakeip'
    data['config'] = json.loads(fake_path.read_text())
    settings.write_text(json.dumps(data))
    current, current_sidecar = prepare_saved()
    assert prepare_saved() == (current, current_sidecar)
    assert graph(current) == graph(migrated) and current_sidecar == sidecar
    core.unlink()
    settings.unlink()
    print('PASS: legacy profiles migrate to the shared FakeIP configuration without rewriting secrets or rules')


def socket_component_tests():
    """Offline upgrade remains possible; startup needs the local DNS component."""
    paths = ['usr/bin/sing-box', 'bin/ubus', 'usr/libexec/obhod/dns-pool-install',
             'etc/obhod/settings.json', 'var/run/obhod/controller-secret',
             'var/run/obhod/active-route.json', 'var/run/obhod/prepared.sha',
             'var/run/obhod/config.json', 'var/run/obhod/bootstrap.json']
    paths.extend(f'var/run/obhod/dns-pool-{group}.json' for group in ('direct', 'proxy', 'bootstrap', 'filter'))
    saved = {name: ((LAB/name).read_bytes(), (LAB/name).stat().st_mode & 0o777)
             if (LAB/name).exists() else None for name in paths}
    module = LAB/'usr/lib/ucode/socket.so'
    backup = module.with_name('socket.so.fixture')
    module.rename(backup)
    calls = LAB/'tmp/socket-install-calls'
    try:
        for name, body in [
            ('usr/bin/sing-box', '[ "$1" != version ] || echo "sing-box version 1.12.22"\nexit 0'),
            ('bin/ubus', "echo '{}'"),
            ('usr/libexec/obhod/dns-pool-install',
             'echo install >> /tmp/socket-install-calls\n'
             'cp /usr/lib/ucode/socket.so.fixture /usr/lib/ucode/socket.so')]:
            target = LAB/name
            target.unlink(missing_ok=True)
            target.write_text('#!/bin/sh\n'+body+'\n'); target.chmod(0o755)
        (LAB/'var/run/obhod/controller-secret').write_text('11111111-2222-4333-8444-555555555555')
        settings = {'profile': {'routing': {'dnsResolverEnabled': False}}, 'options': {},
                    'config': json.loads((ROOT/'.tmp/openwrt-fakeip-config.json').read_text())}
        state = LAB/'etc/obhod/settings.json'
        state.write_text(json.dumps(settings))
        previous = state.read_bytes()
        for _ in range(2):
            result = run(['chroot', LAB, '/usr/libexec/obhod/control', 'prepare'])
            assert result.returncode != 0 and not calls.exists() and not module.exists()
            assert 'ucode-mod-socket' in (LAB/'var/run/obhod/error').read_text()
        assert not (LAB/'var/run/obhod/ready').exists() and state.read_bytes() == previous
        inside('/usr/libexec/obhod/dns-pool-install')
        inside('/usr/libexec/obhod/control', 'prepare')
        assert module.exists() and calls.read_text().splitlines() == ['install']
        inside('/usr/libexec/obhod/control', 'prepare')
        assert calls.read_text().splitlines() == ['install'] and state.read_bytes() == previous
    finally:
        module.unlink(missing_ok=True); backup.rename(module)
        for name, data in saved.items():
            target = LAB/name; target.unlink(missing_ok=True)
            if data is not None:
                target.write_bytes(data[0]); target.chmod(data[1])
        calls.unlink(missing_ok=True)
    print('PASS: missing DNS component fails closed, explicit preparation and idempotent reuse')


def rpc_tests():
    # A deterministic core stub allows startup failure injection without network rules.
    core = LAB / 'usr/bin/sing-box'
    core.write_text('#!/bin/sh\n[ "$1" = version ] && { echo "sing-box version 1.12.22"; exit 0; }\n[ ! -f /tmp/reject-config ]\n')
    core.chmod(0o755)
    manager = LAB / 'etc/init.d/obhod'
    manager.write_text('#!/bin/sh\ncase "$1" in start|restart) rm -f /var/run/obhod/ready; [ ! -f /tmp/reject-start ] || exit 1; touch /var/run/obhod/ready;; stop) rm -f /var/run/obhod/ready;; esac\n')
    manager.chmod(0o755)
    state = json.loads((ROOT / '.tmp/openwrt-legacy-settings.json').read_text())
    state['version'] = 1
    state['profile']['test_padding'] = 'x' * 150000
    state['options'].update(manageDns=False, dnsMode='fakeip')
    state['config'] = json.loads((ROOT / '.tmp/openwrt-fakeip-config.json').read_text())
    def call(method, body):
        result = run(['chroot', LAB, '/usr/libexec/rpcd/obhod', 'call', method], input=json.dumps(body))
        assert result.returncode == 0, result.stderr
        if method == 'subscription':
            assert not result.stderr, result.stderr
        return json.loads(result.stdout)
    # A partial outbound-only fixture must fail graph validation even with a stub core.
    partial = {**state, 'config': {'outbounds': [{'type': 'direct', 'tag': 'direct'}]}}
    result = call('apply', {'settings': json.dumps(partial), 'start': False})
    assert not result['ok'] and 'граф' in result['error'] and not (LAB / 'etc/obhod/settings.json').exists()
    first = json.dumps(state)
    assert 150000 < len(first.encode()) < 196608
    result = call('apply', {'settings': first, 'start': False})
    assert result['ok'], result
    # Small RPC requests carry a large UTF-8 profile without crossing LuCI's
    # single-string parser limit. Splits may fall inside a Unicode character.
    import uuid
    random_dir=LAB/'proc/sys/kernel/random';random_dir.mkdir(parents=True,exist_ok=True)
    (random_dir/'uuid').write_text(str(uuid.uuid4()))
    begin=call('upload',{'action':'begin'}); assert begin['ok'], begin
    token=begin['upload']
    staged=json.loads(first);staged['profile']['test_padding']='Я🌐'*21000
    content=json.dumps(staged,ensure_ascii=False).encode()
    assert len(content)>65536
    assert not call('upload',{'action':'chunk','upload':token,'index':1,'data':'YQ=='})['ok']
    for index,offset in enumerate(range(0,len(content),12288)):
        response=call('upload',{'action':'chunk','upload':token,'index':index,'data':base64.b64encode(content[offset:offset+12288]).decode()})
        assert response['ok'], response
    assert call('apply',{'settings':'','upload':token,'start':False})['ok']
    assert json.loads((LAB/'etc/obhod/settings.json').read_text())==staged
    assert not (LAB/'var/run/obhod'/('upload-'+token)).exists()
    assert not call('upload',{'action':'chunk','upload':'../../etc/config/dhcp','index':0,'data':'YQ=='})['ok']
    assert call('apply',{'settings':first,'start':False})['ok']
    previous = (LAB / 'etc/obhod/settings.json').read_bytes()
    oversized = json.loads(first)
    oversized['profile']['test_padding'] = 'x' * 220000
    assert not call('apply', {'settings': json.dumps(oversized), 'start': False})['ok']
    assert (LAB / 'etc/obhod/settings.json').read_bytes() == previous
    (LAB / 'tmp/reject-config').touch()
    assert not call('apply', {'settings': first, 'start': True})['ok']
    assert (LAB / 'etc/obhod/settings.json').read_bytes() == previous
    (LAB / 'tmp/reject-config').unlink()
    state['profile']['name'] = 'changed'
    (LAB / 'tmp/reject-start').touch()
    assert not call('apply', {'settings': json.dumps(state), 'start': True})['ok']
    assert (LAB / 'etc/obhod/settings.json').read_bytes() == previous
    (LAB / 'tmp/reject-start').unlink()
    assert call('apply', {'settings': json.dumps(state), 'start': True})['ok']
    assert call('status', {})['running']
    assert '1.12.22' in call('status', {})['version']
    # Equivalent JSON does not restart the running service or rewrite flash.
    unchanged=(LAB/'etc/obhod/settings.json').read_bytes()
    (LAB/'var/run/obhod/run-pid').write_text(str(os.getpid()))
    inside('/sbin/uci', 'set', 'obhod.main.enabled=1')
    (LAB/'var/run/obhod/prepared.sha').write_text(inside('/bin/sh','-c','sha256sum /etc/obhod/settings.json /usr/libexec/obhod/prepare.uc')+'\n')
    manager.write_text('#!/bin/sh\necho "$1" >> /tmp/unchanged-start-calls\nexit 1\n'); manager.chmod(0o755)
    same=json.dumps(dict(reversed(list(state.items()))),indent=2)
    assert call('apply',{'settings':same,'start':True})['ok']
    assert (LAB/'etc/obhod/settings.json').read_bytes()==unchanged
    assert not (LAB/'tmp/unchanged-start-calls').exists()
    assert (LAB/'var/run/obhod/ready').exists()
    prepared=LAB/'usr/libexec/obhod/prepare.uc'; old_prepare=prepared.read_bytes()
    prepared.write_bytes(old_prepare+b'\n// App update fixture\n')
    assert not call('apply',{'settings':same,'start':True})['ok'], 'An app update must not be mistaken for a no-op'
    prepared.write_bytes(old_prepare)
    (LAB/'var/run/obhod/run-pid').unlink()
    manager.write_text('#!/bin/sh\ncase "$1" in start|restart) touch /var/run/obhod/ready;; stop) rm -f /var/run/obhod/ready;; esac\n');manager.chmod(0o755)
    assert call('stop', {})['ok']
    assert not call('status', {})['running']
    assert (LAB / 'etc/obhod/settings.json').stat().st_mode & 0o777 == 0o600
    curl = LAB / 'usr/bin/curl'
    curl.write_text('#!/bin/sh\nwhile [ "$#" -gt 0 ]; do if [ "$1" = --output ]; then cp /tmp/subscription-fixture "$2"; exit $?; fi; shift; done\nexit 1\n')
    curl.chmod(0o755)
    content = ('vless://example\\n' * 7000).encode()
    (LAB / 'tmp/subscription-fixture').write_bytes(content)
    result = call('subscription', {'url': 'https://provider.example/subscription'})
    assert result['ok'] and base64.b64decode(result['base64']) == content, { 'response': result if not result.get('ok') else None, 'decoded_bytes': len(base64.b64decode(result.get('base64', ''))), 'expected_bytes': len(content) }
    (LAB / 'tmp/subscription-fixture').write_text(
        'vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443?security=tls#Managed')
    result = call('subscription', {'url': 'https://provider.example/list', 'managed': True})
    assert result['ok'] and result['tunnels'][0]['name'] == 'Managed'
    assert not call('subscription', {'url': 'http://provider.example/list', 'managed': True})['ok']
    settings = LAB / 'etc/obhod/settings.json'
    saved = json.loads(settings.read_text())
    settings.write_text(json.dumps({**saved, 'subscriptionRevision': 'new-revision'}))
    result = call('apply', {'settings': json.dumps(saved), 'start': False})
    assert not result['ok'] and 'Подписка обновилась' in result['error']
    assert json.loads(settings.read_text())['subscriptionRevision'] == 'new-revision'
    settings.write_text(json.dumps(saved))
    # A system HTTP client cannot silently take over DNS when curl is missing.
    curl.rename(LAB / 'tmp/rpc-test-curl')
    try:
        assert not call('subscription', {'url': 'https://provider.example/subscription'})['ok']
    finally:
        (LAB / 'tmp/rpc-test-curl').rename(curl)
    (LAB / 'tmp/subscription-fixture').write_bytes(b'x' * 180000)
    assert not call('subscription', {'url': 'https://provider.example/oversized'})['ok']
    print('PASS: RPC save/start/stop, rejected configs, failed-start rollback and private settings')


def observability_tests():
    import http.server, threading
    state=LAB/'etc/obhod/settings.json'; previous=state.read_bytes()
    settings={'version':1,'profile':{'version':6,'routing':{'activeTunnelId':'aaa','failoverEnabled':True,'enableDiagnostics':False},'tunnels':[{'id':'aaa','name':'First'},{'id':'bbb','name':'Selected'}]},'options':{'interfaces':['br-lan']},'config':{'outbounds':[{'type':'direct','tag':'direct'}],'route':{'rules':[{'action':'sniff'}]}}}
    settings['config'].update(dns={'servers': [{'type': 'fakeip', 'tag': 'fake-dns', 'inet4_range': '198.18.0.0/15'}], 'rules': []}, inbounds=[])
    state.write_text(json.dumps(settings))
    secret='11111111-2222-4333-8444-555555555555'
    (LAB/'var/run/obhod/controller-secret').write_text(secret)
    inside('/usr/bin/ucode','/usr/libexec/obhod/prepare.uc')
    config=json.loads((LAB/'var/run/obhod/config.json').read_text())
    assert config['experimental']['clash_api']['secret']==secret
    assert config['experimental']['clash_api']['external_controller']=='127.0.0.1:2081'
    assert config['log']=={'level':'warn','timestamp':True} and secret not in state.read_text()
    assert next(rule for rule in config['route']['rules'] if rule['action']=='sniff')['timeout']=='1s'
    assert 'timeout' not in json.loads(state.read_text())['config']['route']['rules'][0]
    # The log remains bounded after a large stream and strips credentials.
    content=('INFO https://name:password@example.org/path?token=secret password=supersecret uuid=11111111-2222-4333-8444-555555555555 '+ 'x'*350+'\n')*600
    inside('/usr/bin/ucode','/usr/libexec/obhod/log.uc',input=content)
    journal=(LAB/'var/run/obhod/service.log').read_text()
    assert len(journal.encode())<=32768 and 'supersecret' not in journal and secret not in journal and 'password@example' not in journal
    # Populate sysfs fixtures without exposing the host's actual interfaces.
    inside('/bin/mkdir','-p','/sys/class/net/br-lan','/sys/class/net/br-guest','/sys/class/net/lo','/sys/class/net/obhod-tun')
    for name in ['br-lan','br-guest']:(LAB/'sys/class/net'/name/'operstate').write_text('up\n')
    (LAB/'tmp/network-fixture').write_text(json.dumps({'interface':[{'interface':'lan','l3_device':'br-lan','ipv4-address':[{'address':'192.0.2.1'}]}]}))
    devices=json.loads(inside('/usr/bin/ucode','/usr/libexec/obhod/inspect.uc','interfaces','/tmp/network-fixture'))['devices']
    assert {item['name'] for item in devices}=={'br-lan','br-guest'} and any('192.0.2.1' in item['label'] for item in devices)
    requests = []
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.headers.get('Authorization')=='Bearer '+secret
            requests.append(self.path)
            stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            value={'proxies':{'proxy':{'now':'tunnel-bbb'},'tunnel-bbb':{'history':[{'time':stamp,'delay':83}]}}} if self.path=='/proxies' else {'delay':83}
            body=json.dumps(value).encode();self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
        def log_message(self,*args):pass
    ubus = LAB / 'bin/ubus'
    backup = LAB / 'tmp/real-ubus'
    shutil.copy2(ubus, backup)
    server=http.server.HTTPServer(('127.0.0.1',2081),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        (LAB/'var/run/obhod/ready').touch()
        inside('/usr/libexec/obhod/monitor','once')
        metrics=json.loads((LAB/'var/run/obhod/telemetry.json').read_text())['route']
        assert metrics['name']=='Selected' and metrics['delay']==83 and metrics['checkedAt'] > 0, (
            metrics, requests, (LAB / 'var/run/obhod/active-route.json').exists())
        # procd transport is stubbed, while worker execution, parsing and locks are real.
        ubus.unlink()
        ubus.write_text('''#!/bin/sh
if [ "$1 $2 $3" = 'call service set' ]; then
 command=$(jsonfilter -s "$4" -e '@.instances.task.command[0]')
 action=$(jsonfilter -s "$4" -e '@.instances.task.command[2]')
 token=$(jsonfilter -s "$4" -e '@.instances.task.command[3]')
 "$command" worker "$action" "$token" </dev/null >/dev/null 2>&1 &
 echo '{}';exit 0
fi
echo '{}'
''');ubus.chmod(0o755)
        for name,body in [('usr/sbin/nft','exit 0'),('usr/bin/nslookup','echo "Name: $2";case "$*" in *fakeip-check*) echo "Address: 198.18.0.2";; *) echo "Address: 192.0.2.1";; esac')]:
            target=LAB/name;target.unlink(missing_ok=True);target.write_text('#!/bin/sh\n'+body+'\n');target.chmod(0o755)
        def call(method,body={}):return json.loads(inside('/usr/libexec/rpcd/obhod','call',method,input=json.dumps(body)))
        assert call('status')['routeName']=='Selected'
        assert not call('service',{'action':'start;reboot'})['ok']
        assert call('diagnose')['ok']
        deadline=time.monotonic()+10
        while (LAB/'var/lock/obhod-job.lock').exists() and time.monotonic()<deadline:time.sleep(.05)
        result=call('diagnostics')
        assert len(result['checks'])==7 and all(item['ok'] for item in result['checks']), result
        assert requests == ['/proxies', '/proxies'], 'Diagnostics may read group history but must not influence URLTest'
        assert len(call('logs')['text'].encode())<=32768
        assert call('clearLogs')['ok'] and call('logs')['text']==''
        # Both saved-state start and stop use short RPC calls.
        for action in ['stop','start','restart','stop']:
            assert call('service',{'action':action})['ok']
            deadline=time.monotonic()+10
            while (LAB/'var/lock/obhod-job.lock').exists() and time.monotonic()<deadline:time.sleep(.05)
            assert call('status')['running']==(action in ['start','restart'])
        assert call('service',{'action':'restart'})['ok']
        deadline=time.monotonic()+10
        while (LAB/'var/lock/obhod-job.lock').exists() and time.monotonic()<deadline:time.sleep(.05)
        assert call('status')['jobState']=='error' and not call('status')['running'], 'Restart cannot enable a stopped service'
    finally:
        server.shutdown();server.server_close();thread.join()
        backup.replace(ubus)
        state.write_bytes(previous)
    print('PASS: protected loopback controller, actual selected-route telemetry, bounded redacted RAM log, interface discovery, diagnostics and asynchronous service toggle')


def lifecycle_tests():
    # Exercise the supervisor and FIFO logger without a background probe.
    state=LAB/'etc/obhod/settings.json'; saved=state.read_bytes()
    core=LAB/'usr/bin/sing-box'; original=core.read_bytes()
    (LAB/'proc/net').mkdir(parents=True,exist_ok=True)
    # procd normally starts the encrypted bootstrap and filter first. Use the
    # generated port set for the simulated socket table, not just :1053.
    work = LAB / 'var/run/obhod'
    assert json.loads(saved)['options']['manageDns'] is False
    inside('/usr/libexec/obhod/prepare-config', 'prepare', '/etc/obhod/settings.json', '/var/run/obhod')
    ports = {1053, 1155, 1156}
    bootstrap = json.loads((work / 'bootstrap.json').read_text())
    ports.update(item['listen_port'] for item in bootstrap['inbounds'])
    (LAB/'proc/net/tcp').write_text(''.join(
        f' {i}: 0100007F:{port:04X} 00000000:0000 0A \n' for i, port in enumerate(sorted(ports))))
    core.write_text('#!/bin/sh\necho $$ > /tmp/lifecycle-core-pid\ntrap "exit 0" TERM INT\nwhile :; do sleep 1; done\n');core.chmod(0o755)
    monitor=LAB/'usr/libexec/obhod/monitor'
    old_monitor=monitor.read_bytes()
    monitor.write_text('#!/bin/sh\necho unexpected >> /tmp/unrequested-probe\n')
    process=subprocess.Popen(['chroot',str(LAB),'/usr/libexec/obhod/run'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        deadline=time.monotonic()+5
        while not (LAB/'var/run/obhod/ready').exists() and time.monotonic()<deadline:time.sleep(.05)
        assert (work/'ready').exists(), (process.poll(), (work/'error').read_text() if (work/'error').exists() else '')
        time.sleep(.5)
        pid=int((LAB/'tmp/lifecycle-core-pid').read_text())
        process.terminate();process.wait(timeout=10)
        assert not (LAB/'var/run/obhod/ready').exists()
        try:os.kill(pid,0)
        except ProcessLookupError:pass
        else:raise AssertionError('Core remained alive after supervisor shutdown')
        assert not (LAB/'var/lock/obhod-monitor.lock').exists()
        assert not (LAB/'tmp/unrequested-probe').exists()
    finally:
        if process.poll() is None:process.kill();process.wait()
        monitor.write_bytes(old_monitor)
        core.write_bytes(original);core.chmod(0o755);state.write_bytes(saved)
    print('PASS: actual supervisor starts no automatic probe and stops the core and FIFO logger within the procd deadline')


def recovery_tests():
    """Exercise event recovery with real ash/UCI, without touching host networking."""
    paths=['etc/init.d/obhod','etc/config/obhod','etc/config/network','usr/sbin/nft','bin/ubus',
           'var/run/obhod/run-pid','var/run/obhod/ready','proc/net/tcp']
    saved={name:(LAB/name).read_bytes() if (LAB/name).exists() else None for name in paths}
    calls=LAB/'tmp/recovery-calls'
    try:
        # A link-up event for any configured LAN/WAN can recover after a cold
        # start without WAN. Link-down and loopback do not trigger a restart.
        shutil.copyfile(ROOT/'openwrt/obhod/files/etc/init.d/obhod', LAB/'etc/init.d/obhod')
        (LAB/'etc/config/network').write_text("config interface 'loopback'\nconfig interface 'lan'\nconfig interface 'wan'\nconfig interface 'guest'\n")
        triggers=inside('/bin/sh','-c', '''
. /lib/functions.sh
. /etc/init.d/obhod
procd_add_reload_trigger() { :; }
procd_add_interface_trigger() { echo "$*"; }
service_triggers
echo "delay=$PROCD_RELOAD_DELAY"
''')
        assert 'interface.* wan /usr/libexec/obhod/control recover wan' in triggers
        assert 'interface.* guest /usr/libexec/obhod/control recover guest' in triggers
        assert 'loopback' not in triggers and 'delay=2000' in triggers
        manager=LAB/'etc/init.d/obhod'
        manager.write_text('''#!/bin/sh
echo "$1" >> /tmp/recovery-calls
case "$1" in
 stop) rm -f /var/run/obhod/ready;;
 start) [ ! -f /tmp/recovery-reject ] || exit 1; touch /var/run/obhod/ready;;
esac
''');manager.chmod(0o755)
        (LAB/'usr/sbin/nft').write_text('#!/bin/sh\nexit 0\n');(LAB/'usr/sbin/nft').chmod(0o755)
        (LAB/'bin/ubus').write_text('''#!/bin/sh
if [ "$2" = network.interface.wan ]; then
 [ ! -f /tmp/recovery-wan-up ] && echo '{"up":false}' || echo '{"up":true}'
else echo '{}'; fi
''');(LAB/'bin/ubus').chmod(0o755)
        (LAB/'proc/net/tcp').write_text(' 0: 0100007F:041D 00000000:0000 0A \n')
        pid=LAB/'var/run/obhod/run-pid'; ready=LAB/'var/run/obhod/ready'
        pid.write_text(str(os.getpid()));ready.touch()
        inside('/sbin/uci','set','obhod.main.enabled=0');inside('/sbin/uci','commit','obhod')
        inside('/usr/libexec/obhod/control','recover'); assert not calls.exists()
        inside('/sbin/uci','set','obhod.main.enabled=1');inside('/sbin/uci','commit','obhod')
        inside('/usr/libexec/obhod/control','recover'); assert not calls.exists(), 'Healthy core must keep its connections'
        ready.unlink()
        inside('/usr/libexec/obhod/control','recover'); assert not calls.exists(), 'Do not interrupt a running startup'
        pid.write_text('99999999')
        inside('/bin/mkdir','/var/lock/obhod-apply.lock')
        inside('/usr/libexec/obhod/control','recover'); assert not calls.exists(), 'Respect an active apply/job'
        (LAB/'var/lock/obhod-apply.lock/started').unlink()
        (LAB/'var/lock/obhod-apply.lock/lease').unlink()
        inside('/bin/rmdir','/var/lock/obhod-apply.lock')
        inside('/usr/libexec/obhod/control','recover','wan'); assert not calls.exists(), 'Do not restart during WAN down'
        (LAB/'tmp/recovery-wan-up').touch()
        inside('/usr/libexec/obhod/control','recover','wan')
        assert calls.read_text().splitlines()==['stop','start'] and ready.exists()
        assert inside('/sbin/uci','get','obhod.main.enabled')=='1'
        (LAB/'tmp/recovery-reject').touch();ready.unlink()
        failed=run(['chroot',LAB,'/usr/libexec/obhod/control','recover'])
        assert failed.returncode != 0 and not ready.exists()
        assert inside('/sbin/uci','get','obhod.main.enabled')=='1', 'Keep user intent after a transient failure'
        assert not (LAB/'var/lock/obhod-apply.lock').exists()
    finally:
        for name,data in saved.items():
            file=LAB/name
            if data is None:file.unlink(missing_ok=True)
            else:file.write_bytes(data)
        calls.unlink(missing_ok=True);(LAB/'tmp/recovery-reject').unlink(missing_ok=True);(LAB/'tmp/recovery-wan-up').unlink(missing_ok=True)
    print('PASS: debounced WAN/LAN up recovery, no healthy restart, disabled/busy/startup guards and retry intent')


def installer_tests():
    directory = LAB / 'tmp/installer'
    directory.mkdir()
    for name in ['install.sh', 'installer-plan.uc', 'package-lib.sh', 'core-compat.sh', 'core-select.uc', 'core-opkg.uc', 'core-catalog.json', 'presets.tsv', 'SHA256SUMS', 'LICENSE', 'NOTICE', 'README.md', 'RELEASE-NOTES.md', f'obhod-{VERSION}-r1.apk',
                 f'luci-app-obhod-{VERSION}-r1.apk', f'obhod_{VERSION}-1_all.ipk', f'luci-app-obhod_{VERSION}-1_all.ipk',
                 f'obhod-openwrt-{VERSION}.tar.gz','install-online.sh']:
        shutil.copyfile(PACKAGES / name, directory / name)
    # Resource fixtures are confined to this disposable chroot.
    (LAB / 'proc').mkdir(exist_ok=True)
    def memory(available=196608, total=262144):
        (LAB / 'proc/meminfo').write_text(f'MemTotal: {total} kB\nMemAvailable: {available} kB\n')
    memory()
    (LAB / 'tmp/free-flash').write_text('1048576')
    (LAB / 'tmp/free-tmp').write_text('1048576')
    df = LAB / 'bin/df'
    df.unlink(missing_ok=True)  # Replace the symlink, not the BusyBox binary.
    df.write_text('#!/bin/sh\nn=$(cat /tmp/free-flash); [ "$2" != /tmp ] || n=$(cat /tmp/free-tmp)\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\nroot 1048576 0 %s 0%% /\\n" "$n"\n')
    df.chmod(0o755)
    # Exercise the APK planner against actual native query output before mocking installs.
    actual = inside('/usr/bin/apk', '--no-network', 'query', '--installed', '--format', 'json', '--fields', 'name,version,installed-size,file-size', '*')
    (LAB / 'tmp/native-query.json').write_text(actual)
    assert inside('/usr/bin/ucode', '/tmp/installer/installer-plan.uc', '/tmp/native-query.json', '/tmp/native-query.json') == '0 0'
    (LAB / 'tmp/apk-plan.json').write_text(json.dumps([{'name': 'sing-box', 'version': '1.13.21', 'installed-size': 33554432, 'file-size': 8388608}]))
    (LAB / 'tmp/apk-installed.json').write_text('[]')
    apk = LAB / 'usr/bin/apk'
    apk.write_text('#!/bin/sh\nprintf "apk %s\\n" "$*" >> /tmp/installer-calls\ncase "$*" in *--recursive*) cat /tmp/apk-plan.json;; *--installed*) cat /tmp/apk-installed.json;; --print-arch) echo x86_64;; --no-network*) rm -f /var/run/obhod/ready;; esac\nexit 0\n')
    apk.chmod(0o755)
    calls_file = LAB / 'tmp/installer-calls'
    state = LAB / 'etc/obhod/settings.json'
    state.unlink()
    calls_file.write_text('')
    # SmartBox screenshot: 115 MiB total, 39 MiB available, 59 MiB flash.
    memory(39936, 117760)
    (LAB / 'tmp/free-flash').write_text('61000'); (LAB / 'tmp/free-tmp').write_text('59000')
    output = inside('/bin/sh', '/tmp/installer/install.sh', '--yes')
    assert 'sing-box-tiny' in output and 'apk add sing-box-tiny ' in calls_file.read_text()
    assert any(line.startswith('apk add ') and {'curl', 'ucode-mod-socket'}.issubset(line.split())
               for line in calls_file.read_text().splitlines())
    assert any(line.startswith('apk query --recursive ') and 'curl' in line.split()
               for line in calls_file.read_text().splitlines())
    assert json.loads((LAB / 'etc/obhod/defaults.json').read_text())['presetIds'] == ['discord','telegram','google_ai']
    (LAB / 'etc/obhod/defaults.json').unlink()
    calls_file.write_text('')
    output = inside('/bin/sh', '/tmp/installer/install.sh', '--yes', '--protocols', 'all', '--check-only')
    assert 'мало ОЗУ' in output and 'apk add' not in calls_file.read_text()
    # 30–40 MiB flash is not rejected by the logical uncompressed size estimate.
    for flash in [30720, 40960]:
        (LAB / 'tmp/free-flash').write_text(str(flash))
        inside('/bin/sh', '/tmp/installer/install.sh', '--yes', '--protocols', 'proxy', '--check-only')
    (LAB / 'tmp/free-flash').write_text('61000')
    calls_file.write_text('')
    inside('/bin/sh', '/tmp/installer/install.sh', '--yes', '--protocols', 'none')
    assert 'apk add  firewall4' not in calls_file.read_text()  # shell word splitting removes empty core
    assert 'apk add firewall4' in calls_file.read_text() and 'apk add sing-box' not in calls_file.read_text()
    (LAB / 'etc/obhod/defaults.json').unlink()
    calls_file.write_text('')
    memory(); (LAB / 'tmp/free-flash').write_text('1048576'); (LAB / 'tmp/free-tmp').write_text('1048576')
    for available, total, flash, scratch in [(196608,262144,1024,1048576), (196608,262144,1048576,512)]:
        memory(available,total)
        (LAB / 'tmp/free-flash').write_text(str(flash)); (LAB / 'tmp/free-tmp').write_text(str(scratch))
        result = run(['chroot', LAB, '/bin/sh', '/tmp/installer/install.sh', '--yes'])
        assert result.returncode != 0 and not calls_file.read_text()
    for available, total in [(8192,262144),(60000,64000)]:
        memory(available,total)
        (LAB / 'tmp/free-flash').write_text('1048576'); (LAB / 'tmp/free-tmp').write_text('1048576')
        inside('/bin/sh', '/tmp/installer/install.sh', '--yes', '--check-only')
    calls_file.write_text('')
    memory()
    (LAB / 'tmp/free-flash').write_text('14336'); (LAB / 'tmp/free-tmp').write_text('1048576')
    result = run(['chroot', LAB, '/bin/sh', '/tmp/installer/install.sh', '--yes'])
    assert result.returncode != 0 and 'apk add' not in calls_file.read_text()
    (LAB / 'tmp/apk-installed.json').write_text('[{"name":"sing-box","version":"1.13.21"}]')
    inside('/bin/sh', '/tmp/installer/install.sh', '--yes', '--check-only')
    (LAB / 'tmp/apk-installed.json').write_text('[]')
    (LAB / 'tmp/free-flash').write_text('1048576')
    calls_file.write_text('')
    inside('/bin/sh', '/tmp/installer/install.sh', '--yes', '--check-only')
    assert 'apk add' not in calls_file.read_text() and not (LAB / 'etc/obhod/defaults.json').exists()
    calls_file.write_text('')
    inside('/bin/sh', '/tmp/installer/install.sh', '--yes')
    defaults = json.loads((LAB / 'etc/obhod/defaults.json').read_text())
    assert defaults['presetIds'] == ['russia_inside','discord','meta','telegram','google_ai']
    assert not state.exists()
    # Exercise a real terminal, as used by sh <(wget ...), rather than only flags.
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp('chroot', ['chroot', str(LAB), '/bin/sh', '/tmp/installer/install.sh'])
    os.write(terminal, b'3\n2\n')
    deadline = time.monotonic() + 15
    terminal_output = b''
    while time.monotonic() < deadline:
        if select.select([terminal], [], [], 0.2)[0]:
            try:
                part = os.read(terminal, 65536)
                if not part:
                    break
                terminal_output += part
            except OSError:
                break
    else:
        os.kill(pid, 9)
        raise AssertionError('Interactive installer timed out')
    os.close(terminal)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0, terminal_output.decode(errors='replace')
    assert json.loads((LAB / 'etc/obhod/defaults.json').read_text())['presetIds'] == ['discord','telegram','google_ai']
    before = calls_file.read_text()
    for invalid in ['russia_inside,youtube', 'russia_inside,russia_outside', 'unknown']:
        result = run(['chroot', LAB, '/bin/sh', '/tmp/installer/install.sh', '--protocols', 'all', '--presets', invalid])
        assert result.returncode != 0 and calls_file.read_text() == before
    state.write_text('{"existing":"profile"}')
    inside('/bin/touch', '/var/run/obhod/ready')
    inside('/bin/sh', '/tmp/installer/install.sh', '--protocols', 'all', '--presets', 'minimal')
    assert state.read_text() == '{"existing":"profile"}'
    assert inside('/bin/sh', '-c', 'test -f /var/run/obhod/ready') == ''
    calls = (LAB / 'tmp/installer-calls').read_text()
    assert 'apk update' in calls and f'apk --no-network add --allow-untrusted ./obhod-{VERSION}-r1.apk' in calls
    (LAB / 'etc/apk/world').unlink()
    (LAB / 'etc/openwrt_release').write_text("DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.4'\n")
    opkg = LAB / 'bin/opkg'
    opkg.write_text('#!/bin/sh\n[ "$1" = status ] && exit 0\nprintf "opkg %s\\n" "$*" >> /tmp/installer-calls\ncase "$1" in --noaction) echo "Installing sing-box (1.12.22) to root...";; info) printf "Package: sing-box\\nInstalled-Size: 33554432\\nSize: 8388608\\n";; esac\nexit 0\n')
    opkg.chmod(0o755)
    inside('/bin/mkdir', '-p', '/var/opkg-lists')
    (LAB/'var/opkg-lists/fixture').write_text('Package: sing-box\nInstalled-Size: 33554432\nSize: 8388608\n\n')
    inside('/bin/sh', '/tmp/installer/install.sh', '--yes')
    calls = (LAB / 'tmp/installer-calls').read_text()
    assert 'opkg update' in calls and f'opkg install ./obhod_{VERSION}-1_all.ipk ./luci-app-obhod_{VERSION}-1_all.ipk' in calls
    assert any(line.startswith('opkg install ') and {'curl', 'ucode-mod-socket'}.issubset(line.split())
               for line in calls.splitlines())
    assert any(line.startswith('opkg --noaction install ') and 'curl' in line.split()
               for line in calls.splitlines())
    shutil.copyfile(PACKAGES / f'obhod-openwrt-{VERSION}.tar.gz', LAB / 'tmp/online-bundle.tar.gz')
    script = (PACKAGES / 'install-online.sh').read_text().replace("BUNDLE_API_URL=''", "BUNDLE_API_URL='https://api.github.com/repos/example/releases/assets/1'")
    (LAB / 'tmp/online-installer.sh').write_text(script)
    downloader = '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do case "$1" in --output|-O) cp /tmp/online-bundle.tar.gz "$2"; exit $?;; esac; shift; done\nexit 1\n'
    (LAB / 'usr/bin/curl').write_text(downloader)
    inside('/bin/sh', '/tmp/online-installer.sh', '--yes')
    (LAB / 'usr/bin/curl').rename(LAB / 'tmp/saved-curl')
    wget = LAB / 'usr/bin/wget'
    wget.unlink(missing_ok=True)
    wget.write_text(downloader); wget.chmod(0o755)
    inside('/bin/sh', '/tmp/online-installer.sh', '--yes')
    before_download = calls_file.read_text()
    with (LAB / 'tmp/online-bundle.tar.gz').open('ab') as target:
        target.write(b'tampered')
    result = run(['chroot', LAB, '/bin/sh', '/tmp/online-installer.sh', '--yes'])
    assert result.returncode != 0 and calls_file.read_text() == before_download
    calls = calls_file.read_text()
    with (directory / f'obhod_{VERSION}-1_all.ipk').open('ab') as target:
        target.write(b'tampered')
    result = run(['chroot', LAB, '/bin/sh', '/tmp/installer/install.sh'])
    assert result.returncode != 0
    assert (LAB / 'tmp/installer-calls').read_text() == calls
    print('PASS: RAM/flash/tmp checks, native APK planning, presets, profile preservation, online curl/wget bootstrap, apk/opkg and checksums')


CORE_WORKER_TRANSPORT = '''#!/bin/sh
if [ "$1 $2 $3" = 'call service set' ]; then
 [ ! -f /tmp/reject-worker-start ] || exit 1
 if [ ! -f /tmp/skip-worker-start ]; then
  command=$(jsonfilter -s "$4" -e '@.instances.task.command[0]')
  profile=$(jsonfilter -s "$4" -e '@.instances.task.command[2]')
  token=$(jsonfilter -s "$4" -e '@.instances.task.command[3]')
  version=$(jsonfilter -s "$4" -e '@.instances.task.command[4]')
  "$command" worker "$profile" "$token" "$version" </dev/null >/dev/null 2>&1 &
 fi
fi
echo '{}'
'''


def core_job_tests():
    ubus=LAB/'bin/ubus';shutil.copyfile(ubus,LAB/'tmp/core-real-ubus');ubus.unlink()
    ubus.write_text(CORE_WORKER_TRANSPORT);ubus.chmod(0o755)
    (LAB / 'etc/apk/world').write_text('')
    (LAB / 'proc/meminfo').write_text('MemTotal: 117760 kB\nMemAvailable: 39936 kB\n')
    (LAB / 'tmp/free-flash').write_text('61000'); (LAB / 'tmp/free-tmp').write_text('59000')
    calls = LAB / 'tmp/installer-calls'; calls.write_text('')
    apk = LAB / 'usr/bin/apk'
    apk.write_text('#!/bin/sh\nprintf "apk %s\\n" "$*" >> /tmp/installer-calls\ncase "$*" in *--recursive*) cat /tmp/apk-plan.json;; *--installed*) cat /tmp/apk-installed.json;; add*) sleep 1;; esac\nexit 0\n')
    state = LAB / 'etc/obhod/settings.json'
    state.write_text('{"version":1,"profile":{"version":6,"tunnels":[]}}')
    inside('/sbin/uci', 'set', 'obhod.main.enabled=0'); inside('/sbin/uci', 'commit', 'obhod')
    (LAB / 'var/run/obhod/ready').unlink(missing_ok=True)
    def rpc(method, body):
        output = inside('/usr/libexec/rpcd/obhod', 'call', method, input=json.dumps(body))
        return json.loads(output)
    def wait_job():
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = rpc('status', {})
            if not status['coreBusy']: return status
            time.sleep(0.05)
        raise AssertionError('Core installer did not finish')
    assert not rpc('installCore', {'profile':'lite;reboot'})['ok']
    assert not rpc('installCore', {'profile':'full','version':'1.13.21;reboot'})['ok']
    assert not rpc('installCore', {'profile':'full','version':'1.13.21-obhod.999'})['ok']
    (LAB/'tmp/reject-worker-start').touch()
    assert not rpc('installCore', {'profile':'lite'})['ok']
    assert not (LAB/'var/lock/obhod-core.lock').exists() and not (LAB/'var/lock/obhod-apply.lock').exists()
    (LAB/'tmp/reject-worker-start').unlink()
    (LAB/'tmp/skip-worker-start').touch()
    assert rpc('installCore', {'profile':'lite'})['ok']
    assert rpc('status', {})['coreBusy'], 'A newly scheduled worker gets a startup grace period'
    assert not rpc('removeCore', {})['ok'], 'Removal cannot overlap an installation'
    old_token=(LAB/'var/lock/obhod-core.lock/token').read_text().strip()
    (LAB/'var/lock/obhod-core.lock/started').write_text('1\n')
    assert not rpc('status', {})['coreBusy'], 'A worker that never started cannot hold the lock forever'
    assert not (LAB/'var/lock/obhod-apply.lock').exists()
    assert run(['chroot', LAB, '/usr/libexec/obhod/core-install', 'worker', 'lite', old_token]).returncode != 0
    (LAB/'tmp/skip-worker-start').unlink()
    (LAB / 'var/run/obhod/ready').touch()
    assert not rpc('installCore', {'profile':'lite'})['ok']
    (LAB / 'var/run/obhod/ready').unlink()
    assert rpc('installCore', {'profile':'lite'})['ok']
    assert not rpc('installCore', {'profile':'full'})['ok']
    assert not rpc('stop', {})['ok']
    assert wait_job()['coreState'] == 'done'
    assert 'apk add sing-box-tiny sing-box' in calls.read_text()
    # Downgrading must never silently break a saved WireGuard connection.
    state.write_text('{"version":1,"profile":{"version":6,"tunnels":[{"type":"wireguard"}]}}')
    before = calls.read_text()
    assert rpc('installCore', {'profile':'lite'})['ok']
    status = wait_job()
    assert status['coreState'] == 'error' and 'WireGuard' in status['coreMessage']
    assert calls.read_text() == before
    state.write_text('{"version":1,"profile":{"version":6,"tunnels":[]}}')
    assert rpc('installCore', {'profile':'full'})['ok']
    status = wait_job()
    assert status['coreState'] == 'done'
    assert "apk add sing-box !sing-box-tiny" in calls.read_text()
    assert 'мало ОЗУ' in (LAB/'var/run/obhod/core-log').read_text()
    before = calls.read_text()
    (LAB/'tmp/free-flash').write_text('1024')
    assert rpc('installCore', {'profile':'full'})['ok']
    assert wait_job()['coreState'] == 'error'
    assert calls.read_text().count('apk add ') == before.count('apk add ')
    inside('/bin/mkdir', '/var/lock/obhod-core.lock', '/var/lock/obhod-apply.lock')
    (LAB/'var/lock/obhod-core.lock/pid').write_text('2147483647\n')
    # A live package-manager child must retain the lock after its worker dies.
    pidof=LAB/'bin/pidof';pidof.rename(LAB/'tmp/core-real-pidof')
    pidof.write_text(f'#!/bin/sh\n[ ! -f /tmp/package-busy ] || echo {os.getpid()}\n');pidof.chmod(0o755)
    (LAB/'tmp/package-busy').touch()
    assert rpc('status', {})['coreBusy']
    (LAB/'tmp/package-busy').unlink()
    status = rpc('status', {})
    assert not status['coreBusy'] and status['coreState'] == 'error' and 'прерван' in status['coreMessage']
    # A zombie still passes kill -0, but must not block subsequent operations.
    inside('/bin/mkdir', '/var/lock/obhod-core.lock', '/var/lock/obhod-apply.lock')
    (LAB/'var/lock/obhod-core.lock/pid').write_text(str(os.getpid())+'\n')
    process_dir=LAB/'proc'/str(os.getpid());process_dir.mkdir(exist_ok=True)
    (process_dir/'stat').write_text(str(os.getpid())+' (worker) Z 0 0 0\n')
    assert not rpc('status', {})['coreBusy']
    (process_dir/'stat').unlink();process_dir.rmdir()
    pidof.unlink();(LAB/'tmp/core-real-pidof').rename(pidof)
    shutil.copyfile(LAB/'tmp/core-real-ubus',ubus)
    print('PASS: asynchronous LuCI core job, serialization, injection rejection, SmartBox budget and WireGuard downgrade protection')


def apk_switch_tests():
    with tempfile.TemporaryDirectory(prefix='obhod-apk-switch-') as temporary:
        stage = Path(temporary) / 'stage'; stage.mkdir()
        root = Path(temporary) / 'root'; root.mkdir()
        for name in ['sing-box','sing-box-tiny']:
            (stage / 'core-fixture').write_text(name)
            args = [APK,'mkpkg','--info','name:'+name,'--info','version:1-r1','--info','arch:noarch','--files',stage,'--output',Path(temporary)/(name+'.apk')]
            if name.endswith('tiny'): args += ['--info','provides:sing-box','--info','depends:!sing-box']
            assert run(args).returncode == 0
        def add(*packages):
            result = run([APK,'--root',root,'--initdb','--no-network','--no-scripts','add','--allow-untrusted',*packages])
            assert result.returncode == 0, result.stdout + result.stderr
        add(Path(temporary)/'sing-box-tiny.apk')
        add(Path(temporary)/'sing-box.apk', '!sing-box-tiny')
        assert (root/'core-fixture').read_text() == 'sing-box'
        add(Path(temporary)/'sing-box-tiny.apk', 'sing-box')
        assert (root/'core-fixture').read_text() == 'sing-box-tiny'
    print('PASS: native APK atomically replaces tiny/full in both directions with shared files and world pins')


def update_tests():
    # Execute the updater shipped in the previous release, as on a router.
    shutil.copyfile(APK, LAB/'usr/bin/apk'); (LAB/'usr/bin/apk').chmod(0o755)
    (LAB/'proc').mkdir(exist_ok=True)
    (LAB/'proc/meminfo').write_text('MemTotal: 262144 kB\nMemAvailable: 196608 kB\n')
    df = LAB/'bin/df'
    df.unlink(missing_ok=True)
    df.write_text('#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\nroot 1048576 0 1048576 0%% /\\n"\n')
    df.chmod(0o755)
    # Earlier installer-planning fixtures intentionally emptied world. Restore
    # its application pins before removing the optional component, so APK does
    # not garbage-collect the real installed application and virtual base deps.
    (LAB/'etc/apk/world').write_text('obhod-testdeps\nobhod\nluci-app-obhod\n')
    inside('/usr/bin/apk', '--no-network', '--no-scripts', 'del', 'ucode-mod-socket')
    assert not (LAB / 'usr/lib/ucode/socket.so').exists()
    for name in [f'obhod-{PREVIOUS_VERSION}-r1.apk',f'luci-app-obhod-{PREVIOUS_VERSION}-r1.apk']:
        shutil.copyfile(PREVIOUS_PACKAGES/name, LAB/'tmp'/name)
    inside('/usr/bin/apk','--no-network','--no-scripts','add','--allow-untrusted',f'/tmp/obhod-{PREVIOUS_VERSION}-r1.apk',f'/tmp/luci-app-obhod-{PREVIOUS_VERSION}-r1.apk')
    base = LAB/'usr/libexec/obhod'
    (LAB/'usr/share/obhod/version').parent.mkdir(parents=True,exist_ok=True)
    (LAB/'usr/share/obhod/version').write_text(PREVIOUS_VERSION+'\n')
    (base/'control').write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> /tmp/update-controls\nexit 0\n'); (base/'control').chmod(0o755)
    (LAB/'etc/init.d/rpcd').write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> /tmp/update-rpcd\nexit 0\n')
    (LAB/'etc/init.d/rpcd').chmod(0o755)
    ubus = LAB/'bin/ubus'; ubus.unlink(missing_ok=True)
    ubus.write_text('''#!/bin/sh
if [ "$1 $2 $3" = 'call service set' ]; then
 command=$(jsonfilter -s "$4" -e '@.instances.job.command[0]')
 action=$(jsonfilter -s "$4" -e '@.instances.job.command[2]')
 token=$(jsonfilter -s "$4" -e '@.instances.job.command[3]')
 "$command" worker "$action" "$token" </dev/null >/dev/null 2>&1 &
 echo '{}'; exit 0
fi
echo '{}'
'''); ubus.chmod(0o755)
    downloader = LAB/'bin/uclient-fetch'; downloader.unlink(missing_ok=True)
    downloader.write_text('''#!/bin/sh
while [ "$#" -gt 0 ]; do case "$1" in -O|--output) output=$2;shift;; --doh-url) shift;; https://*) url=$1;; esac;shift;done
case "$url" in
 https://raw.githubusercontent.com/Ktoto59/obhod-releases/main/openwrt/release.json) cp /tmp/update-metadata "$output";;
 https://api.github.com/repos/Ktoto59/obhod-releases/releases/assets/1) cp /tmp/update-bundle "$output";;
 *) exit 1;;
esac
'''); downloader.chmod(0o755)
    shutil.copyfile(downloader, LAB/'usr/bin/curl')
    (LAB/'usr/bin/curl').chmod(0o755)
    state = LAB/'etc/obhod/settings.json'; state.write_text('{"saved":"profile","version":1,"profile":{"version":6,"tunnels":[]}}')
    previous = state.read_bytes()
    (LAB/'var/run/obhod/ready').unlink(missing_ok=True)
    (LAB/'tmp/free-flash').write_text('61000'); (LAB/'tmp/free-tmp').write_text('59000')
    archive = (PACKAGES/f'obhod-openwrt-{VERSION}.tar.gz').read_bytes()
    metadata = {'version':VERSION,'tag':f'openwrt-v{VERSION}','bundleUrl':'https://api.github.com/repos/Ktoto59/obhod-releases/releases/assets/1','bundleSha256':hashlib.sha256(archive).hexdigest()}
    (LAB/'tmp/update-bundle').write_bytes(archive)
    def write_metadata(data): (LAB/'tmp/update-metadata').write_text(json.dumps(data))
    def job(action):
        inside('/usr/libexec/obhod/update','start',action)
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            if not (LAB/'var/lock/obhod-update.lock').exists():
                return (LAB/'var/run/obhod/update-state').read_text().strip(), (LAB/'var/run/obhod/update-message').read_text()
            time.sleep(.05)
        raise AssertionError('Updater did not finish')
    write_metadata(metadata)
    result,message = job('check'); assert result == 'available', (result,message)
    assert state.read_bytes() == previous and not (LAB/'tmp/update-controls').exists()
    for mutation in [{'bundleUrl':'https://example.org/evil'}, {'tag':'v0.18.0'}, {'version':f'{VERSION};reboot'}, {'bundleSha256':'x'*64}]:
        write_metadata({**metadata,**mutation}); result,message = job('install')
        assert result == 'error' and state.read_bytes() == previous
        assert not (LAB/'tmp/update-controls').exists()
    write_metadata(metadata)
    (LAB/'tmp/update-bundle').write_bytes(archive+b'tampered')
    result,message = job('install'); assert result == 'error' and 'Контрольная сумма' in message
    assert not (LAB/'tmp/update-controls').exists()
    # Even a correctly hashed archive must not extract traversal or symlinks.
    for mode in ['traversal','symlink']:
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode='w:gz') as tar:
            entry=tarfile.TarInfo('../escaped' if mode=='traversal' else 'link')
            if mode=='symlink': entry.type=tarfile.SYMTYPE;entry.linkname='/etc/obhod/settings.json'
            tar.addfile(entry)
        invalid=buf.getvalue(); (LAB/'tmp/update-bundle').write_bytes(invalid)
        write_metadata({**metadata,'bundleSha256':hashlib.sha256(invalid).hexdigest()})
        result,message=job('install'); assert result=='error' and state.read_bytes()==previous, (result,message)
    assert not (LAB/'tmp/escaped').exists()
    (LAB/'tmp/update-bundle').write_bytes(archive); write_metadata(metadata)
    result,message=job('install')
    assert result=='done', (result,message,(LAB/'var/run/obhod/update-log').read_text()[-2500:])
    assert (LAB/'usr/share/obhod/version').read_text().strip()==VERSION
    assert not (LAB/'usr/lib/ucode/socket.so').exists(), 'Offline update must not require fetching the optional DNS component'
    assert state.read_bytes()==previous
    # The updater releases its lock before the deferred rpcd reload finishes.
    deadline=time.monotonic()+3
    while not (LAB/'tmp/update-rpcd').exists() and time.monotonic()<deadline:time.sleep(0.05)
    assert (LAB/'tmp/update-rpcd').read_text().splitlines()==['reload']
    curl = LAB/'usr/bin/curl'
    saved_curl = curl.rename(LAB/'tmp/update-curl')
    try:
        result,message=job('check')
        assert result=='error' and 'пакет curl' in message, (result,message)
        assert state.read_bytes()==previous
    finally:
        saved_curl.rename(curl)
    result,message=job('check'); assert result=='current', (result,message)
    configs={name:(LAB/name).read_bytes() for name in ['etc/config/obhod','etc/config/dhcp']}
    for version in [PREVIOUS_VERSION,VERSION]:
        inside('/usr/bin/apk','--no-network','--no-scripts','add','--allow-untrusted',
            f'/tmp/obhod-{version}-r1.apk',f'/tmp/luci-app-obhod-{version}-r1.apk')
        assert (LAB/'usr/share/obhod/version').read_text().strip()==version
        assert state.read_bytes()==previous
        assert all((LAB/name).read_bytes()==data for name,data in configs.items())
    print(f'PASS: real APK application rollback {VERSION} -> {PREVIOUS_VERSION} -> {VERSION} preserves profile and UCI/DNS')
    print(f'PASS: native APK self-update from {PREVIOUS_VERSION}, profile preservation, deferred rpcd reload, version check and unsafe metadata/archive rejection')


def ipk_tests():
    archive = TOOLS / 'rootfs-24.10.4.tar.gz'
    checked_download('https://downloads.openwrt.org/releases/24.10.4/targets/x86/64/openwrt-24.10.4-x86-64-rootfs.tar.gz',
                     archive, 'e7f8ab84eef55c7eb23492de7b0517dbc23fbedaa4abbb680fe64720c309dc03')
    with tempfile.TemporaryDirectory(prefix='obhod-opkg-lab-') as temporary:
        lab = Path(temporary)
        run(['tar', '-xzf', archive, '-C', lab], check=True)
        run(['chroot', lab, '/bin/mkdir', '-p', '/var/lock'], check=True)
        for source in PACKAGES.glob('*.ipk'):
            shutil.copyfile(source, lab / 'tmp' / source.name)
        for name in [f'obhod_{PREVIOUS_VERSION}-1_all.ipk', f'luci-app-obhod_{PREVIOUS_VERSION}-1_all.ipk']:
            shutil.copyfile(PREVIOUS_PACKAGES/name, lab/'tmp'/name)
        spec = importlib.util.spec_from_file_location('builder', ROOT / 'scripts/build-openwrt-packages.py')
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        control = b'Package: obhod-testdeps\nVersion: 1\nArchitecture: all\nProvides: kmod-tun, kmod-nft-tproxy, kmod-nft-queue\nDescription: Isolated test dependencies\n'
        (lab / 'tmp/testdeps.ipk').write_bytes(builder.tar_bytes({
            'debian-binary': (b'2.0\n', 0o644), 'control.tar.gz': (builder.tar_bytes({'control': (control, 0o644)}), 0o644),
            'data.tar.gz': (builder.tar_bytes({}), 0o644)}))
        result = run(['chroot', lab, '/bin/opkg', '--offline-root', '/', 'install', '/tmp/testdeps.ipk'])
        assert result.returncode == 0, result.stdout + result.stderr
        result = run(['chroot', lab, '/bin/opkg', '--offline-root', '/', 'install',
                      f'/tmp/obhod_{VERSION}-1_all.ipk', f'/tmp/luci-app-obhod_{VERSION}-1_all.ipk'])
        assert result.returncode == 0, result.stdout + result.stderr
        assert not (lab / 'usr/lib/ucode/socket.so').exists()
        assert SOCKET_MODULE.is_file(), 'Set OBHOD_TEST_SOCKET_MODULE to the cached native socket.so'
        socket_control = b'Package: ucode-mod-socket\nVersion: 1\nArchitecture: all\nDepends: libc, ucode\nDescription: Isolated native socket module fixture\n'
        (lab / 'tmp/socket.ipk').write_bytes(builder.tar_bytes({
            'debian-binary': (b'2.0\n', 0o644),
            'control.tar.gz': (builder.tar_bytes({'control': (socket_control, 0o644)}), 0o644),
            'data.tar.gz': (builder.tar_bytes({'usr/lib/ucode/socket.so': (SOCKET_MODULE.read_bytes(), 0o755)}), 0o644)}))
        result = run(['chroot', lab, '/bin/opkg', '--offline-root', '/', 'install',
                      '/tmp/socket.ipk'])
        assert result.returncode == 0, result.stdout + result.stderr
        result = run(['chroot', lab, '/usr/bin/ucode', '-e',
                      'import * as socket from "socket"; if (type(socket.connect) != "function") exit(1);'])
        assert result.returncode == 0, result.stdout + result.stderr
        assert (lab / 'usr/libexec/rpcd/obhod').exists()
        assert (lab / 'www/luci-static/resources/obhod/core.js').exists()
        assert (lab / 'www/luci-static/resources/obhod/overview.css').exists()
        assert (lab / 'etc/obhod').stat().st_mode & 0o777 == 0o700
        # Real opkg mutations with a deterministic offline repository transport.
        # Dependencies and signatures are not bypassed in production code.
        def inside_lab(*args):
            result = run(['chroot', lab, *args])
            assert result.returncode == 0, result.stdout + result.stderr
            return result
        inside_lab('/bin/mkdir', '-p', '/var/opkg-lists', '/var/run/obhod', '/tmp/core-repo', '/proc')
        (lab / 'proc/meminfo').write_text('MemTotal: 262144 kB\nMemAvailable: 196608 kB\n')
        df = lab / 'bin/df'; df.unlink(missing_ok=True)
        df.write_text('#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\nroot 1048576 0 1048576 0%% /\\n"\n'); df.chmod(0o755)
        metadata = []
        for name in ['sing-box','sing-box-tiny']:
            control = f'Package: {name}\nVersion: 1.13.21\nArchitecture: all\nInstalled-Size: 100000\nDescription: Isolated core fixture\n'
            if name.endswith('tiny'): control += 'Provides: sing-box\nConflicts: sing-box\n'
            payload = builder.tar_bytes({'debian-binary': (b'2.0\n',0o644),
                'control.tar.gz':(builder.tar_bytes({'control':(control.encode(),0o644)}),0o644),
                'data.tar.gz':(builder.tar_bytes({'usr/bin/sing-box':(name.encode(),0o755)}),0o644)})
            (lab/'tmp/core-repo'/f'{name}.ipk').write_bytes(payload)
            metadata.append(control+f'Size: {len(payload)}\nSHA256sum: {hashlib.sha256(payload).hexdigest()}\nFilename: {name}.ipk\n')
        (lab / 'var/opkg-lists/fixture').write_text('\n'.join(metadata))
        with (lab/'etc/opkg.conf').open('a') as config: config.write('\nsrc fixture file:///tmp/core-repo\n')
        config = lab/'etc/opkg.conf'
        config.write_text(config.read_text().replace('option check_signature', '# Unsigned offline test fixture'))
        native = lab/'bin/opkg'; native.rename(lab/'bin/opkg-real')
        native.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> /tmp/core-calls
case "$1" in
 update) exit 0;;
 download) cp "/tmp/core-repo/$2.ipk" .; exit $?;;
 install) case "$2" in */sing-box/*.ipk) [ ! -f /tmp/reject-core ] || exit 1;; esac;;
esac
exec /bin/opkg-real --conf /etc/opkg.conf --offline-root / "$@"
'''); native.chmod(0o755)
        inside_lab('/bin/opkg','install','/tmp/core-repo/sing-box-tiny.ipk')
        core_ubus=lab/'bin/ubus';core_ubus.unlink(missing_ok=True)
        core_ubus.write_text(CORE_WORKER_TRANSPORT);core_ubus.chmod(0o755)
        def job(profile):
            inside_lab('/usr/libexec/obhod/core-install','start',profile)
            deadline = time.monotonic()+10
            while time.monotonic()<deadline:
                if not (lab/'var/lock/obhod-core.lock').exists():
                    return (lab/'var/run/obhod/core-state').read_text().strip(), (lab/'var/run/obhod/core-message').read_text()
                time.sleep(0.05)
            raise AssertionError('opkg core job did not finish')
        (lab/'tmp/reject-core').touch()
        status,message = job('full')
        assert status == 'error' and 'восстановлено' in message, (status,message,(lab/'var/run/obhod/core-log').read_text(), inside_lab('/bin/opkg','info','sing-box').stdout, inside_lab('/bin/opkg','info','sing-box-tiny').stdout)
        assert (lab/'usr/bin/sing-box').read_text() == 'sing-box-tiny'
        (lab/'tmp/reject-core').unlink()
        status,message = job('full')
        assert status == 'done', (status,message,(lab/'var/run/obhod/core-log').read_text())
        assert (lab/'usr/bin/sing-box').read_text() == 'sing-box'
        status,message = job('lite')
        assert status == 'done', (status,message,(lab/'var/run/obhod/core-log').read_text())
        assert (lab/'usr/bin/sing-box').read_text() == 'sing-box-tiny'
        # A tampered cached archive cannot cause removal of the working core.
        before = (lab/'tmp/core-calls').read_text()
        with (lab/'tmp/core-repo/sing-box.ipk').open('ab') as output: output.write(b'tampered')
        status,message = job('full')
        assert status == 'error' and 'Контрольная сумма' in message, (status,message)
        assert (lab/'usr/bin/sing-box').read_text() == 'sing-box-tiny'
        assert (lab/'tmp/core-calls').read_text().count('\nremove ') == before.count('\nremove ')
        # Exercise the same self-updater with the other supported package manager.
        inside_lab('/bin/opkg','remove','ucode-mod-socket')
        assert not (lab/'usr/lib/ucode/socket.so').exists()
        inside_lab('/bin/opkg','--force-downgrade','install',f'/tmp/obhod_{PREVIOUS_VERSION}-1_all.ipk',f'/tmp/luci-app-obhod_{PREVIOUS_VERSION}-1_all.ipk')
        (lab/'usr/share/obhod').mkdir(parents=True,exist_ok=True)
        (lab/'usr/share/obhod/version').write_text(PREVIOUS_VERSION+'\n')
        for relative in ['bin/ubus','bin/uclient-fetch','etc/init.d/rpcd','tmp/update-metadata','tmp/update-bundle']:
            target=lab/relative; target.unlink(missing_ok=True); shutil.copyfile(LAB/relative,target)
            if relative.startswith(('bin/','etc/')): target.chmod(0o755)
        control=lab/'usr/libexec/obhod/control'; control.write_text('#!/bin/sh\nexit 0\n');control.chmod(0o755)
        profile=lab/'etc/obhod/settings.json'; profile.write_text('{"saved":"opkg profile"}')
        inside_lab('/usr/libexec/obhod/update','start','install')
        deadline=time.monotonic()+15
        while (lab/'var/lock/obhod-update.lock').exists() and time.monotonic()<deadline: time.sleep(.05)
        result=(lab/'var/run/obhod/update-state').read_text().strip()
        assert result=='done', (result,(lab/'var/run/obhod/update-log').read_text()[-2500:])
        assert profile.read_text()=='{"saved":"opkg profile"}'
        assert (lab/'usr/share/obhod/version').read_text().strip()==VERSION
        assert not (lab/'usr/lib/ucode/socket.so').exists(), 'Offline update must not require fetching the optional DNS component'
        configs={name:(lab/name).read_bytes() for name in ['etc/config/obhod','etc/config/dhcp']}
        for version in [PREVIOUS_VERSION,VERSION]:
            inside_lab('/bin/opkg','--force-downgrade','install',f'/tmp/obhod_{version}-1_all.ipk',f'/tmp/luci-app-obhod_{version}-1_all.ipk')
            assert (lab/'usr/share/obhod/version').read_text().strip()==version
            assert profile.read_text()=='{"saved":"opkg profile"}'
            assert all((lab/name).read_bytes()==data for name,data in configs.items())
    print('PASS: real OpenWrt 24.10 installation of both IPK packages without optional socket and native socket import')
    print('PASS: native opkg tiny/full switching, verified predownload, failed-install rollback and tamper rejection')
    print(f'PASS: native opkg self-update from {PREVIOUS_VERSION} preserves the saved profile')
    print(f'PASS: real opkg application rollback {VERSION} -> {PREVIOUS_VERSION} -> {VERSION} preserves profile and UCI/DNS')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='obhod-openwrt-lab-', dir='/tmp') as temporary:
        LAB = Path(temporary)
        prepare()
        subscription_tests()
        kernel_route_tests()
        dns_tests()
        schema_tests()
        socket_component_tests()
        rpc_tests()
        observability_tests()
        lifecycle_tests()
        recovery_tests()
        installer_tests()
        core_job_tests()
        apk_switch_tests()
        update_tests()
        ipk_tests()
