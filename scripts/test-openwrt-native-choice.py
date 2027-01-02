#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run inside an isolated Linux lab with the two pinned OpenWrt rootfs archives."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import unittest

spec = importlib.util.spec_from_file_location('audit', Path(__file__).with_name('test-openwrt-audit.py'))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class NativeChoice(unittest.TestCase):
    manager = 'apk'
    setUp = audit.Audit.setUp
    run_in = audit.Audit.run_in
    write = audit.Audit.write
    rpc = audit.Audit.rpc

    def test_version_list(self):
        apk = self.manager == 'apk'
        selector = '/usr/libexec/obhod/core-select.uc'
        def catalog(arch):
            r = self.run_in('/usr/bin/ucode', selector, '/usr/share/obhod/core-catalog.json',
                            arch, self.manager, 'list', '25.12' if apk else '24.10')
            self.assertEqual(r.returncode, 0, r.stderr)
            return json.loads(r.stdout)
        self.assertFalse(catalog('aarch64_cortex-a53')['installed'])
        if apk:
            self.write('lib/apk/db/installed',
                       'P:obhod-core-native\nV:0.2.0-r24\n\nP:sing-box\nV:1.13.21-r500\n')
        else:
            self.write('usr/lib/opkg/status',
                       'Package: obhod-core-native\nVersion: 0.2.0-24\nStatus: install ok installed\n\n'
                       'Package: sing-box\nVersion: 1.13.21-500\nStatus: install ok installed\n\n'
                       'Package: sing-box-tiny\nVersion: 1.13.21-300\nStatus: deinstall ok not-installed\n')
        arm = catalog('aarch64_cortex-a53')
        self.assertEqual(arm['installed'], dict(native='0.2.0-r24', legacy='1.13.21-obhod.5', legacyProfile='full'))
        self.assertEqual({r['profile']:r['value'] for r in arm['native']},
                         dict(full='0.2.0-r28', router='0.2.0-r27'))
        self.assertTrue(all(r['downloadBytes'] > 0 and r['installedBytes'] > 0 for r in arm['native']))
        self.assertEqual([r['profile'] for r in catalog('mipsel_24kc')['native']], ['full'])
        self.assertEqual(catalog('unknown')['native'], [])
        file = self.lab/'usr/share/obhod/native-packages.tsv'
        file.write_text(file.read_text()*2)
        self.assertIsNone(catalog('aarch64_cortex-a53')['native'])

    def test_status(self):
        settings = self.lab / 'etc/obhod/settings.json'
        settings.unlink(missing_ok=True)
        result = self.rpc('status')
        self.assertEqual(result['backend'], 'native')
        self.assertFalse(result['nativeInstalled'])
        self.assertFalse(result['configured'])
        self.assertFalse(settings.exists())
        self.write('etc/obhod/defaults.json', '{"version":1,"backend":"sing-box","presetIds":[]}')
        self.assertEqual(self.rpc('status')['backend'], 'sing-box')
        self.write('etc/obhod/defaults.json', '{"version":1,"backend":"native","presetIds":[]}')
        for backend in (None, 'native', 'sing-box'):
            obj = {'version': 1, 'profile': {'tunnels': []}}
            if backend:
                obj['backend'] = backend
            body = json.dumps(obj)
            self.write('etc/obhod/settings.json', body)
            state = self.rpc('status')
            self.assertEqual(state['backend'], backend or 'sing-box')
            self.assertEqual(settings.read_text(), body)

    def test_catalog(self):
        catalog = self.lab/'usr/share/obhod/native-packages.tsv'
        rows = [s.split() for s in catalog.read_text().splitlines() if s]
        self.assertEqual(len(rows), 14)
        self.assertEqual(len({r[3] for r in rows}), len(rows))
        for manager, arch, profile, asset, checksum, size, _, _ in rows:
            result = self.selection(manager, arch, profile)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((self.lab/'tmp/native-selection').read_text().split()[:3], [asset, checksum, size])
        for manager in ('apk', 'opkg'):
            self.assertNotEqual(self.selection(manager, 'mipsel_24kc', 'router').returncode, 0)
            self.assertNotEqual(self.selection(manager, 'unknown', 'full').returncode, 0)
        row = next(r for r in rows if r[0] == self.manager and r[1] == 'x86_64' and r[2] == 'full')
        catalog.write_text((' '.join(row)+'\n')*2)
        self.assertNotEqual(self.selection(*row[:3]).returncode, 0)
        row[4] = '0'*63
        catalog.write_text(' '.join(row)+'\n')
        self.assertNotEqual(self.selection(*row[:3]).returncode, 0)

    def selection(self, manager, arch, flavor, prepare=False):
        return self.run_in('/bin/sh', '-ec', """
            set -u
            manager=$1
            compat_arch=$2
            compat_release=24.10
            [ "$1" != apk ] || compat_release=25.12
            detect_core_platform() { :; }
            die() { echo "$*" >&2; exit 1; }
            work=/tmp
            native_catalog=/usr/share/obhod/native-packages.tsv
            native_local=/tmp
            . /usr/libexec/obhod/native-package.sh
            select_native_package "$3"
            [ "$4" = no ] || prepare_native_package
        """, 'test', manager, arch, flavor, 'yes' if prepare else 'no')

    def test_local_asset(self):
        catalog = self.lab / 'usr/share/obhod/native-packages.tsv'
        asset = 'obhod-core-native-example.'+('apk' if self.manager == 'apk' else 'ipk')
        data = b'test'*1024
        digest = hashlib.sha256(data).hexdigest()
        catalog.write_text(f'{self.manager} x86_64 full {asset} {digest} 4096 8192 {digest}\n')
        package = self.lab/'tmp'/asset
        for content, ok in ((data, True), (data[:-1], False), (data[:-1]+b'x', False)):
            package.write_bytes(content)
            result = self.selection(self.manager,'x86_64','full', True)
            self.assertEqual(result.returncode == 0, ok, result.stderr)

    @unittest.skipUnless(os.getenv('OBHOD_NATIVE_ASSETS'), 'Local Native packages not supplied')
    def test_install_release_packages(self):
        # Start with the smaller revision, then exercise the LuCI full upgrade.
        self.write('proc/meminfo', 'MemTotal: 262144 kB\nMemAvailable: 167772 kB\n')
        self.write('bin/df', '#!/bin/sh\necho header; echo "x 0 0 200000 x"\n')
        # Only local, release-pinned archives are used in this test.
        # The minimal rootfs omits kmod-tun. Supply the exact local release
        # package without executing kernel module loader scripts on the host.
        apk = self.manager == 'apk'
        release = '25.12.6' if apk else '24.10.4'
        source = audit.ROOT/'.tmp/openwrt-tools/vm'/release
        module, = source.glob('kmod-tun*.'+('apk' if apk else 'ipk'))
        expected = ('7cd0d957458e6feb37afffed1a972532977bbb4a5acc1349a7aeb2366a91a074' if apk else
                    'cba8b4e0edbdfabf3803dd439e9f756ddf5267601b8946318c633e1b45eb2edf')
        self.assertEqual(hashlib.sha256(module.read_bytes()).hexdigest(), expected)
        shutil.copyfile(module, self.lab/'tmp'/module.name)
        cmd = (['apk', '--no-network', '--no-scripts', 'add', '--allow-untrusted'] if apk else
               ['/bin/sh', '-c', 'IPKG_NO_SCRIPT=1 opkg install "$1"', 'test'])
        dep = self.run_in(*cmd, '/tmp/'+module.name)
        self.assertEqual(dep.returncode, 0, (dep.stdout, dep.stderr))
        assets = Path(os.environ['OBHOD_NATIVE_ASSETS'])
        catalog = self.lab/'usr/share/obhod/native-packages.tsv'
        settings = self.write('etc/obhod/settings.json', '{"version":1,"profile":{}}')
        initial = settings.read_bytes()
        for flavor in ('router', 'full'):
            row, = [s.split() for s in catalog.read_text().splitlines()
                    if s.split()[:3] == [self.manager, 'x86_64', flavor]]
            local = assets / row[3]
            self.assertEqual(hashlib.sha256(local.read_bytes()).hexdigest(), row[4])
            shutil.copyfile(local, self.lab/'tmp'/local.name)
            if flavor == 'router':
                result = self.run_in('/bin/sh', '-ec', """
                    set -u
                    die() { echo "$*" >&2; exit 1; }
                    . /usr/libexec/obhod/package-lib.sh
                    detect_manager
                    work=/tmp
                    native_catalog=/usr/share/obhod/native-packages.tsv
                    native_local=/tmp
                    . /usr/libexec/obhod/native-package.sh
                    select_native_package router
                    prepare_native_package
                    install_native_package
                """)
                self.assertEqual(result.returncode, 0, (flavor, result.stdout, result.stderr))
            else:
                # Capture procd's exact command and run its worker once. Serve
                # the pinned bytes locally in place of the future release URL.
                self.write('bin/ubus', """#!/bin/sh
[ "$1" = call ] && [ "$2" = service ] || exit 1
case "$3" in
  set) printf '%s' "$4" > /tmp/procd ;;
  list) echo '{}' ;;
  *) exit 1 ;;
esac
""")
                self.write('bin/uclient-fetch', f"""#!/bin/sh
[ "$4" = -O ] && [ "$6" = "https://github.com/Ktoto59/obhod-releases/releases/download/openwrt-v0.1.22/{row[3]}" ] || exit 1
cp /tmp/{row[3]} "$5"
""")
                command_file = self.lab/'tmp/procd'
                ready = self.write('var/run/obhod/ready', '1')
                self.assertFalse(self.rpc('installCore', {'profile':'native','version':'auto'})['ok'])
                self.assertFalse(command_file.exists())
                ready.unlink()
                self.assertFalse(self.rpc('installCore', {'profile':'native','version':'other'})['ok'])
                self.assertFalse(command_file.exists())
                ok = self.rpc('installCore', {'profile':'native','version':'auto'})
                self.assertTrue(ok['ok'], ok)
                cmd = json.loads(command_file.read_text())['instances']['task']['command']
                self.assertEqual(cmd[:3], ['/usr/libexec/obhod/core-install', 'worker', 'native'])
                result = self.run_in(*cmd)
                log = self.lab/'var/run/obhod/core-log'
                self.assertEqual(result.returncode, 0, (result.stderr, log.read_text() if log.exists() else ''))
                self.assertEqual(self.rpc('status')['coreState'], 'done')
            binary = self.lab/'usr/bin/obhod-core'
            self.assertEqual(hashlib.sha256(binary.read_bytes()).hexdigest(), row[7])
            self.assertEqual(settings.read_bytes(), initial)
            state = self.rpc('status')
            self.assertTrue(state['nativeInstalled'])
            self.assertEqual(state['nativeWireguard'], flavor == 'full')
            versions = self.rpc('coreVersions')
            revision = '0.2.0-r28' if flavor == 'full' else '0.2.0-r27'
            self.assertEqual(versions['installed']['native'], revision)
            self.assertIn(revision, [r['value'] for r in versions['native']])
            self.assertEqual(state['backend'], 'sing-box')

    def test_installer(self):
        # Real shell, jsonfilter and jshn. Only dependency management and
        # filesystem capacity are simulated. No downloads, starts or network.
        src = audit.ROOT/'openwrt'
        root = self.lab/'tmp/setup'
        root.mkdir()
        for path in [src/'install.sh',src/'presets.tsv',
                     *(audit.BASE/'usr/libexec/obhod'/f for f in
                       ('core-compat.sh','native-package.sh','installer-plan.uc','package-lib.sh')),
                     audit.BASE/'usr/share/obhod/native-packages.tsv']:
            shutil.copyfile(path, root/path.name)
        # Keep detection of the package manager and real platform metadata.
        with (root/'package-lib.sh').open('a') as f:
            f.write('\nresolve_sizes() { installed_bytes=0; download_bytes=0; }\n')
        self.write('proc/meminfo', 'MemTotal: 262144 kB\nMemAvailable: 167772 kB\n')
        self.write('bin/df', '#!/bin/sh\necho header; echo "x 0 0 200000 x"\n')
        manager_path = 'usr/bin/apk' if self.manager == 'apk' else 'bin/opkg'
        self.write(manager_path, """#!/bin/sh
case "$1" in
  print-architecture) echo 'arch x86_64 100' ;;
  --no-network) [ "$2" = add ] && [ "$3" = --allow-untrusted ] || exit 5; echo "$*" >>/tmp/actions ;;
  update|add|install) echo "$*" >>/tmp/actions ;;
  status) exit 0 ;;
  *) exit 4 ;;
esac
""")
        self.write('bin/uclient-fetch', '#!/bin/sh\ntouch /tmp/download; exit 1\n')
        version = (audit.BASE/'usr/share/obhod/version').read_text().strip()
        for pkg in ('obhod','luci-app-obhod'):
            (root/(f'{pkg}-{version}-r1.apk' if self.manager=='apk' else f'{pkg}_{version}-1_all.ipk')).touch()
        defaults = self.lab/'etc/obhod/defaults.json'
        settings = self.lab/'etc/obhod/settings.json'
        settings.unlink(missing_ok=True)
        defaults.unlink(missing_ok=True)
        files = sorted(root.iterdir())
        (root/'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in files))

        def install(*opts, ok=True):
            result = self.run_in('/bin/sh', '/tmp/setup/install.sh', '--yes', '--presets', 'minimal', *opts)
            self.assertEqual(result.returncode == 0, ok, (opts, result.stdout, result.stderr))
            return result

        install('--check-only')
        self.assertFalse(defaults.exists())
        actions = self.lab/'tmp/actions'
        actions.write_text('')
        invalid = install(ok=False)
        self.assertIn('пакет Native', invalid.stderr)
        self.assertEqual(actions.read_text().splitlines(), ['update'])
        self.assertFalse(defaults.exists())
        (self.lab/'tmp/download').unlink()
        self.assertFalse((self.lab/'tmp/download').exists())
        install('--protocols','none')
        self.assertEqual(json.loads(defaults.read_bytes())['backend'], 'native')
        self.assertFalse(settings.exists())
        install('--protocols','none','--backend','sing-box')
        install('--protocols','none')
        self.assertEqual(json.loads(defaults.read_bytes())['backend'], 'sing-box')
        previous = defaults.read_bytes()
        for backend in (None, 'native', 'sing-box'):
            body = json.dumps({'profile':{}} if backend is None else {'backend':backend, 'profile':{}})
            self.write('etc/obhod/settings.json', body)
            install('--protocols','none')
            other = 'sing-box' if backend == 'native' else 'native'
            denied = install('--backend',other,'--protocols','none',ok=False)
            self.assertIn('LuCI', denied.stderr)
            self.assertEqual(settings.read_text(), body)
            self.assertEqual(defaults.read_bytes(), previous)
        self.assertFalse((self.lab/'tmp/download').exists())


class NativeChoiceIPK(NativeChoice):
    manager = 'opkg'


if __name__ == '__main__':
    unittest.main(verbosity=2)
