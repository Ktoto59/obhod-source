#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot a disposable OpenWrt disk on disconnected TAPs inside a new netns."""
import argparse
import contextlib
import hashlib
import http.server
import importlib
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import vmguard

lab = importlib.import_module("openwrt-lab")
tun = lab.tun
BASE = Path(__file__).resolve().parents[1]
KERNELS = {
    '24.10.4': '06199141695a347a586964d89bffea5b2da3e75728e91fe826ed55e4b6aecc3c',
    '25.12.6': '8f70595f3a6eec3112e007450a1a600153904deffa52ab368712342583cb387c',
}
# ABI-compatible virtual machines. These do not model a physical SoC.
VM_TARGETS = {
    'amd64': ('x86', 'x86_64', 'qemu-system-x86_64', 'ttyS0', 'virtio-net-pci'),
    'arm64': ('armsr', 'aarch64_generic', 'qemu-system-aarch64', 'ttyAMA0', 'virtio-net-pci'),
    'mipsle': ('malta', 'mipsel_24kc', 'qemu-system-mipsel', 'ttyS0', 'e1000'),
}
IMAGES = {
    ('arm64','24.10.4'): ('5175c026ad2fb75ef7db7e6b61889e9304ad444081bb972831f451cc58f974b2','b9e784570872f0c3875d75c54eba842fa6f8a9fb2503897080db240fff6431a3'),
    ('arm64','25.12.6'): ('2b9ce48df5536e993ee691339057828488e4a31be9c2bb5d3f6120f1135fcbb0','8fcb00eb886d9add37e111a4ec43d47d57aa74742281c6a8f348a7a7ec37edb7'),
    ('mipsle','24.10.4'): ('c73022e3bfc9a3af51df9974469f0c3954c9e71335e469aa23d86b9b6c49b52e','d0ef95700f695c55b748544feadede35707525632ad855faf3a39bd9609b379c'),
    ('mipsle','25.12.6'): ('865d6e9054635ccd92c56c736f5d4fcd837988411f490060752f8cb0d106105c','9a62f76e09293e473a8bbeb574c5d2e66f88f1c5db1009b90c016f298ce00e63'),
}
NETWORK = """config interface 'loopback'
    option device 'lo'
    option proto 'static'
    option ipaddr '127.0.0.1'
    option netmask '255.0.0.0'

config device
    option name 'br-lan'
    option type 'bridge'
    list ports 'eth0'

config interface 'lan'
    option device 'br-lan'
    option proto 'static'
    option ipaddr '10.11.0.1'
    option netmask '255.255.255.0'
    list ip6addr 'fd00:11::1/64'

config interface 'wan'
    option device 'eth1'
    option proto 'static'
    option ipaddr '10.12.0.1'
    option netmask '255.255.255.0'
    option gateway '10.12.0.2'
    list ip6addr 'fd00:12::1/64'
    option ip6gw 'fd00:12::2'
"""
BOOT = """#!/bin/sh
grep -q ' obhod_lab=disposable' /proc/cmdline || exit 1
set -e
cd /root/lab
echo VM-BOOT
read started rest < /proc/uptime
echo VM-CLOCK setup "$started"
if ls /root/lab/kmod-e1000* >/dev/null 2>&1; then
    dmesg | grep -E 'CPU frequency|sched_clock|Switched to clocksource' || true
fi
uname -a
sleep 2
ip addr show
if [ ! -f installed ]; then
    cat ca.pem >> /etc/ssl/certs/ca-certificates.crt
    if [ -f /etc/apk/world ]; then
        apk add --no-network --allow-untrusted /root/lab/*.apk
        apk info | grep obhod
    else
        opkg install /root/lab/kmod-*.ipk /root/lab/ucode-*.ipk
        opkg install /root/lab/obhod-core-*.ipk /root/lab/obhod_*.ipk /root/lab/luci-app-*.ipk
        opkg list-installed | grep obhod
    fi
    touch installed
    if ls /root/lab/kmod-e1000* >/dev/null 2>&1; then
        [ -d /sys/module/e1000 ] || modprobe e1000
        /etc/init.d/network restart
        # Malta has no NIC at factory boot, until its kmod package is
        # installed. Finish provisioning the guest before testing the app.
        for attempt in $(seq 1 25); do
            if ip route | grep -q 'default via 10.12.0.2' && [ "$(cat /sys/class/net/br-lan/carrier 2>/dev/null)" = 1 ]; then break; fi
            sleep 1
        done
        /etc/init.d/dnsmasq restart
    fi
    # Both client packages request an rpcd reload. Test their actual
    # registration, without racing them with an additional manual restart.
    sync
    sleep 2
fi
sha256sum -c verify
test -c /dev/net/tun
# Both services can be between restart and readiness during a cold boot.
for attempt in $(seq 1 30); do
    if [ -e /sys/class/net/eth1 ] && ip route | grep -q 'default via 10.12.0.2' &&
        ip -6 route | grep -q 'default via fd00:12::2' && ! ip -6 addr | grep -q tentative &&
        pidof dnsmasq && ubus list | grep -x obhod; then break; fi
    sleep 1
done
ip route | grep 'default via 10.12.0.2' || { ip addr; logread | tail -30; exit 1; }
ip -6 route | grep 'default via fd00:12::2' || { ip -6 addr; exit 1; }
if ip -6 addr | grep -q tentative; then ip -6 addr; exit 1; fi
ubus list | grep -x obhod
pidof dnsmasq || { logread | tail -30; exit 1; }
# On the first MIPS boot, rpcd can be reloaded again by the network
# after listing the object. Wait for the read-only method to be callable.
for attempt in $(seq 1 15); do
    if ubus -t 8 call obhod status >/dev/null; then
        sleep 1
        ubus -t 8 call obhod status >/dev/null && break
    fi
    echo VM-STATUS-WAIT "$attempt"
    sleep 1
done
ubus -t 8 call obhod status >/dev/null || { logread | tail -25; exit 1; }
grep -Eh '^(server=|no-resolv|local-service|cache-size=)' /var/etc/dnsmasq.conf.* || true
logread | grep 'dnsmasq' | tail -16 || true
obhod-core version
nft list tables
read finished rest < /proc/uptime
echo VM-CLOCK ready "$finished"
echo VM-READY
exec /root/lab/guest
"""
SNAP = """#!/bin/sh
echo --network
ip rule show
ip -6 rule show
ip route
ip -6 route
nft list tables
echo --service
ps w | grep -E 'dnsmasq|obhod|sing-box'
cat /var/run/obhod/error /var/run/obhod/native-start.json 2>/dev/null || true
test ! -f /var/run/obhod/network-obhod-tun.json || echo network-journal
test ! -e /var/run/obhod/fw4-native.nft || echo network-journal-fw4
if [ -x /usr/bin/sing-box ]; then
    # Only service lifecycle events from our disposable guest. No arguments,
    # peer addresses or configuration from the application logs.
    logread | grep -E ' (obhod: |procd: Instance obhod|dnsmasq.*: (started,|exiting on receipt))' | tail -14
    tail -12 /tmp/lab-legacy-stages 2>/dev/null || true
fi
echo --done
"""
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verified(path, expected):
    if not path.is_file() or sha(path)!=expected:
        raise ValueError('Missing or unverified '+str(path))
    return path

def write(path, data):
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError(path)
    path.write_text(data)
    path.chmod(0o755)

class VM:
    bind = '10.12.0.2'
    def __init__(self, stack, args):
        self.stack = stack
        self.args = args
        self.version = v = args.version
        self.arch=args.arch
        target,package_arch,qemu,tty,nic=VM_TARGETS[self.arch]
        self.qemu,self.tty=qemu,tty
        modules=args.tools/'vm'
        if target=='x86':
            self.kernel = verified(modules/(v+'-kernel'), KERNELS[v])
            name, checksum = lab.ROOTFS[v]
            archive = verified(args.tools/name, checksum)
            index='openwrt-modules.sha256'
        else:
            modules=modules/target
            kh,fh=IMAGES[self.arch,v]
            kernel,rootfs=(('armsr-armv8-generic-kernel.bin','armsr-armv8-rootfs.tar.gz') if target=='armsr'
                           else ('malta-le-vmlinux.elf','malta-le-default-rootfs.tar.gz'))
            self.kernel=verified(modules/v/f'openwrt-{v}-{kernel}',kh)
            archive=verified(modules/v/f'openwrt-{v}-{rootfs}',fh)
            index=f'openwrt-{target}.sha256'
        self.tmp = temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="obhod-qemu-", dir='/tmp')))
        root = temp/'stage'
        root.mkdir()
        subprocess.run(['tar','xzf',archive,'-C',root],check=True)
        self.dir = d = root/'root/lab'
        d.mkdir(mode=0o700)
        write(root/'etc/config/network', NETWORK)
        write(root/'etc/rc.local', f'#!/bin/sh\n/root/lab/boot >/dev/{tty} 2>&1 &\nexit 0\n')
        if target!='x86':
            # The primary UART is reserved for the test bridge on these boards.
            table=root/'etc/inittab'
            assert not table.is_symlink()
            table.write_text(''.join(line for line in table.read_text().splitlines(True) if ':ask' not in line))
        write(d/'boot', BOOT)
        write(d/'snapshot', SNAP)
        ext = '.apk' if v.startswith('25.') else '.ipk'
        hashes=(BASE/'testdata'/index).read_text().splitlines()
        for row in hashes:
            digest, filename = row.split()
            if filename.endswith(ext):
                filename=Path(filename).name
                shutil.copyfile(verified(modules/v/filename,digest),d/filename)
        catalog = json.loads((args.packages/'packages.json').read_bytes())
        packages=[row for row in catalog if row['filename'].endswith(ext) and
                  (row['profile']=='client' or row['profile']==args.profile and row['arch']==package_arch)]
        assert len(packages)==3
        for row in packages:
            src = verified(args.packages/row['filename'],row['packageSHA256'])
            shutil.copyfile(src,d/src.name)
        self.digests = {Path(p['filename']).name:p['packageSHA256'] for p in packages}
        self.binary = next(p for p in packages if p['profile']!='client')['sha256']
        verified(args.binary,self.binary)
        checks=[self.binary+'  /usr/bin/obhod-core']
        for package in ('luci-app-obhod','obhod'):
            for file,(content,_) in lab.pack.source_files(package).items():
                if file not in ('usr/share/obhod/version','etc/config/obhod'):
                    checks.append(hashlib.sha256(content).hexdigest()+'  /'+file)
        (d/'verify').write_text('\n'.join(checks)+'\n')
        if args.legacy:
            shutil.copyfile(args.legacy,d/'sing-box')
            (d/'sing-box').chmod(0o755)
        shutil.copyfile(args.agent,d/'guest')
        (d/'guest').chmod(0o755)
        self.nics = []
        assert os.getpid()==1 and socket.if_nameindex()==[(1,'lo')]
        for idx, sn in enumerate((11,12)):
            name = f'tap{idx}'
            tun.ip('tuntap','add','dev',name,'mode','tap')
            tun.ip('link','set',name,'up')
            tun.ip('addr','add',f'10.{sn}.0.2/24','dev',name)
            tun.ip('-6','addr','add',f'fd00:{sn}::2/64','dev',name,'nodad')
            self.nics += ['-netdev',f'tap,id=n{idx},ifname={name},script=no,downscript=no,vhost=off',
                          '-device',f'{nic},netdev=n{idx},romfile=,mac=52:54:00:aa:00:0{idx+1}']
        tun.ip('route','add','default','via','10.11.0.1','dev','tap0')
        tun.ip('-6','route','add','default','via','fd00:11::1','dev','tap0')
        self.boots = []
        self.clocks = []
        # Do not silently fall back to another timebase on an accelerator error.
        self.accel = ('kvm' if self.arch == 'amd64' and os.access('/dev/kvm', os.R_OK | os.W_OK)
                      else 'tcg')
        self.p = None
        self.args.logs.mkdir(parents=True,exist_ok=True)
        stack.callback(self.close)
        self.upgrade = None
        if os.getenv('OBHOD_LAB_UPGRADE') == '1':
            from vmupgrade import Upgrade
            assert args.stdio and not args.peer and not args.router_check
            self.upgrade = Upgrade(self, lab.pack, ext, package_arch, verified)

    def write(self, path, data, mode):
        assert path=='etc/ssl/certs/lab.pem'
        (self.dir/'ca.pem').write_bytes(data)

    def close(self):
        if self.p:
            lab.cleanup_process(self.p)
            self.p.stdin.close()
            self.p.stdout.close()
            self.p = None

    def start(self):
        disk = self.tmp/'disk.ext4'
        if not disk.exists():
            subprocess.run(['mkfs.ext4','-F','-q','-d',self.tmp/'stage',disk,'256M'],
                           stdout=subprocess.DEVNULL, check=True)
        self.close()
        log = self.args.logs/f'vm-{self.arch}-{self.version}-{len(self.boots)+1}.log'
        self.boots.append(log.name)
        self.clocks.append(dict(boot=log.name, startup=[], accelerator=self.accel))
        emulator=Path(os.environ['QEMU']).with_name(self.qemu) if os.getenv('QEMU') else self.qemu
        machine,cpu,dev,drive={
            'amd64':('pc,accel='+self.accel,'qemu64','sda','ide'),
            'mipsle':('malta','24Kf','sda','ide'),
            'arm64':('virt','cortex-a53','vda','virtio'),
        }[self.arch]
        line = [emulator,'-nodefaults','-machine',machine,'-cpu',cpu,
                '-m',str(self.args.ram),'-display','none','-monitor','none','-no-reboot']
        if self.arch=='amd64':
            line+=['-serial','file:'+str(log)]
        line += ['-serial','stdio','-drive',f'file={disk},format=raw,if={drive},cache=writeback',
                 '-kernel',str(self.kernel),'-append',f'root=/dev/{dev} rootfstype=ext4 rw rootwait console={self.tty},115200n8 panic=2 quiet obhod_lab=disposable',
                 *self.nics]
        if os.getenv('QB'):
            if self.arch=='amd64':
                line += ['-bios',os.environ['QB']]
            line += ['-L',os.environ['QL']]
        self.p = subprocess.Popen(line,stdin=subprocess.PIPE,stdout=subprocess.PIPE,bufsize=0)
        with log.open('wb') if self.arch!='amd64' else contextlib.nullcontext() as console:
            assert self.receive(240,console)=='guest ready'
        self.clocks[-1]['begin']=self.clock()
        self.save_clocks()
        if self.arch != 'amd64':  # KVM writes the boot console to a separate log.
            vmguard.check_startup(self.clocks[-1])

    def receive(self, seconds, console=None):
        deadline=time.monotonic()+seconds
        packet=bytearray()
        while len(packet)<2**21:
            timeout=deadline-time.monotonic()
            if timeout<=0 or not select.select([self.p.stdout],[],[],timeout)[0]:
                raise TimeoutError('guest serial response, see '+self.boots[-1])
            data=os.read(self.p.stdout.fileno(),65536)
            if not data:
                raise EOFError('guest stopped unexpectedly, see '+self.boots[-1])
            packet.extend(data)
            while b'\n' in packet:
                record,_,packet=packet.partition(b'\n')
                if console and not record.startswith(b'{"result":"guest ready"'):
                    console.write(record+b'\n')
                    console.flush()
                    if record.startswith(b'VM-CLOCK '):
                        _,stage,uptime=record.decode('ascii').split()
                        self.clocks[-1]['startup'].append(dict(stage=stage,guestSec=float(uptime),
                            hostUs=time.monotonic_ns()//1000,utcUs=time.time_ns()//1000))
                        self.save_clocks()
                    continue
                if not record.startswith(b'{"result":') and self.arch!='amd64':
                    print('QEMU:',record[:200],file=sys.stderr)
                    continue
                reply=json.loads(record)
                if reply.get('error'):
                    raise RuntimeError('guest: '+reply['error'])
                return reply['result']
        raise ValueError('oversized response')

    def raw(self, method, data=None):
        packet=memoryview((json.dumps(dict(method=method,data=data),separators=(',',':'))+'\n').encode())
        while packet:
            n=self.p.stdin.write(packet)
            if not n:
                raise EOFError('guest serial write')
            packet=packet[n:]
        return self.receive(72)

    def call(self, method, data=None):
        return json.loads(self.raw(method,data))

    def clock(self):
        before=time.monotonic_ns()//1000
        wall=time.time_ns()//1000
        raw_before=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)//1000
        guest=int(self.raw('monotonic'))
        raw_after=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)//1000
        return dict(beforeUs=before,afterUs=time.monotonic_ns()//1000,utcUs=wall,guestUs=guest,
                    rawBeforeUs=raw_before,rawAfterUs=raw_after)

    def save_clocks(self):
        (self.args.logs/'clocks.json').write_text(json.dumps(self.clocks,indent=2)+'\n')

    def end_clock(self):
        row=self.clocks[-1]
        if 'end' not in row:
            row['end']=self.clock()
            self.save_clocks()
        vmguard.check_clock(row, self.arch)
        return self.clocks

    def reboot(self):
        self.end_clock()
        self.raw('boot')
        self.p.communicate(timeout=90)
        self.start()

    def finish(self):
        self.end_clock()
        self.raw('poweroff')
        self.p.communicate(timeout=90)

class DirectDNS(http.server.BaseHTTPRequestHandler):
    """Only the VM's non-protected names can reach this isolated DoH address."""
    def log_message(self,*args):
        pass
    def do_POST(self):
        assert self.path=='/dns-query'
        n=int(self.headers['Content-Length'])
        assert 12<=n<=65535
        wire=self.rfile.read(n)
        question=wire[12:wire.index(b'\0',12)]
        protected=question.lower().endswith(b'\x07example\x03org')
        if protected:
            self.server.protected+=1
        self.server.queries+=1
        response=lab.router.dns.answer(wire)
        self.send_response(200)
        self.send_header('Content-Length',str(len(response)))
        self.send_header('Content-Type','application/dns-message')
        self.end_headers()
        self.wfile.write(response)

class Scenario(lab.Scenario):
    def __init__(self, vm, *args):
        super().__init__(vm,*args)
        # NTP and other OS services may resolve names outside the test rule.
        # Answer them here so no external address is contacted. Count any
        # mistake in protected traffic, even if the end result was a FakeIP.
        tun.ip('addr','add','198.51.101.53/32','dev','tap1')
        self.direct=vm.stack.enter_context(http.server.ThreadingHTTPServer(('198.51.101.53',443),DirectDNS))
        self.stops=[]
        self.direct.queries=self.direct.protected=0
        self.direct.socket=lab.VlessExit.tls.wrap_socket(self.direct.socket,server_side=True)
        threading.Thread(target=self.direct.serve_forever,args=(.1,),daemon=True).start()
        vm.stack.callback(self.direct.shutdown)

    def idle(self, timeline=None):
        def ready():
            st=self.sys.call('status')
            if timeline is not None:
                core=json.loads(st.get('nativeStatus') or '{}')
                item={k:st.get(k) for k in ('running','enabled','jobBusy','applyBusy','error')}
                item.update({k:core.get(k) for k in ('result','pid','started','active','generation',
                                                      'operation','networkPending')})
                item['issue']=(core.get('error') or {}).get('code')
                timeline.append(item)
            return not st['jobBusy'] and not st.get('applyBusy') and st
        return lab.until(ready,35)

    def active(self, prev=None):
        samples=[]
        def ready():
            st=self.sys.call('status')
            if st['running'] and st.get('nativeStatus'):
                status=json.loads(st['nativeStatus'])
                if status['pid']!=prev:
                    return status
            samples.append({k:st.get(k) for k in ('running','enabled','jobBusy','applyBusy','backend','error')})
            time.sleep(1)
        try:
            return lab.until(ready,100)
        except TimeoutError:
            print('Last readiness samples',samples[-3:],file=sys.stderr)
            raise

    def lan_tcp(self,dest,expected):
        actual=self.lan(sys.executable,lab.router.__file__,'client','tcp',dest,expected).strip()
        assert actual==expected,(actual,expected)

    def probe(self, expected):
        s=self.sys
        before=len(self.events)
        assert s.raw('router')==expected
        assert (expected,'VLESS','198.51.100.77',8443) in self.events[before:]
        before=len(self.events)
        tun.request(expected,timeout=15)
        assert (expected,'VLESS','198.51.100.77',8443) in self.events[before:]
        self.seq+=1
        before=len(self.events)
        address=lab.router.dns.lookup(('10.11.0.1',53),f'vm{self.seq}.lab.example.org')
        assert address.startswith('198.18.'),address
        assert (expected,'DoH','198.51.101.53') in self.events[before:]
        assert not self.direct.protected
        self.lan_tcp(address,expected)
        if self.seq==1:
            for family,dst,prefix in [(4,'203.0.113.53','198.18.'),(6,'2001:db8::53','2001:2:')]:
                name=f'intercept{family}.lab.example.org'
                ip=self.lan(sys.executable,lab.router.__file__,'client','dns',dst,name).strip()
                assert ip.startswith(prefix),ip
                self.lan_tcp(ip,expected)
            previous=self.direct.queries
            # A direct control through the same interception path. dnsmasq
            # may suppress documentation ranges in answers by design.
            direct=self.lan(sys.executable,lab.router.__file__,'client','dns','203.0.113.53','direct-lab.example.net')
            assert direct.strip()=='192.0.2.7',direct
            assert self.direct.queries>previous and not self.direct.protected
        assert '127.0.0.1#1053' in s.raw('dns')
        st=s.call('status')
        assert st['running'] and st['backend']=='native'
        index=int(s.raw('ifindex'))
        info=json.loads(st['nativeStatus'])
        assert info['pid']
        self.routed.append(dict(exit=expected,ifindex=index,address=address,core=info,route=st['routeName']))
        return self.routed[-1]

    def cmd(self, method, data):
        vm=self.sys
        if vm.upgrade and method == 'service' and data.get('action') == 'start' and not vm.upgrade.offline:
            vm.upgrade.while_disabled(self)
        if vm.upgrade and method == 'probe' and not vm.upgrade.steps:
            vm.upgrade.switch(self, 'B', 'A', pending=False)
            return self.routed[-1]
        if method in ('hold','release','probe'):
            return super().cmd(method,data)
        if method=='rawConflict':
            before=vm.call('state')
            response=vm.call(method)
            assert response['error']['code']=='conflict' and response['error']['path']=='profile'
            assert before==vm.call('state')
            return response['error']
        if method=='read':
            return vm.raw('read',data)
        if method=='feed':
            self.feed.payload['/feed']={'bad':b'vless://not-valid','missing':self.links().splitlines()[0].encode(),
                'swap':self.links(True).encode(),'normal':self.links().encode()}[data]
            # List checks and the subscription clock share the service's
            # operation lock. A scheduled tick may yield to another job.
            # Observe the request, not the name of the most recent job.
            before=self.feed.received.count('/feed')
            self.idle()
            for attempt in range(3):
                vm.raw('feed' if not attempt else 'tick')
                state=self.idle()
                if self.feed.received.count('/feed')!=before:
                    break
                assert state.get('jobAction')!='subscription-refresh',state.get('jobMessage')
                print('Scheduled tick deferred',state.get('jobAction'),file=sys.stderr)
            assert self.feed.received.count('/feed')==before+1,(data,state.get('jobAction'))
            assert state['subscriptionState'] in ['done','error'],state.get('subscriptionMessage')
            return state['subscriptionMessage']
        if method=='refreshLists':
            before=vm.call('status')
            initial=json.loads(before['nativeStatus'])
            for dest in ('203.0.113.3','2001:db8:5::4'):
                self.lan_tcp(dest,'B')
            original=vm.raw('list')
            for body in (b'{"version":3,',b'{"version":3,"rules":[{"ip_cidr":["198.51.102.0/24"]}]}'):
                self.feed.payload['/list.json']=body
                vm.raw('expire')
                observed=self.idle()
                assert observed['jobAction']=='native-lists'
                current=json.loads(observed['nativeStatus'])
                assert current['pid']==initial['pid'] and before['nativeRevision']==observed['nativeRevision']
                if body.endswith(b','):
                    assert observed['jobState']=='error' and vm.raw('list')==original and current['generation']==initial['generation']
                else:
                    assert observed['jobState']=='done' and vm.raw('list')==body.decode() and current['generation']==initial['generation']+1
                    self.lan_tcp('198.51.102.7','B')
            return dict(srs=True,malformedRejected=True,samePath=True,applied=current['generation'])
        if method=='reload':
            active=self.active()
            original=int(vm.raw('ifindex'))
            with vmguard.meter():
                outage=vmguard.outage(self,lab.VlessExit.reject_b)
                windows=[vmguard.watch(self,op) for op in ('restart','reload')]
            durations=[w['recoveryMs'] for w in windows]
            assert len(durations)==2 and all(isinstance(t,int) and t>=0 for t in durations)
            self.lan_tcp('198.51.102.7','B')
            standalone=self.active()
            assert all(standalone[k]==active[k] for k in ('pid','active','started','generation'))
            assert int(vm.raw('ifindex'))==original and not standalone.get('networkPending')
            self.firewallOnly=dict(restartMs=durations[0],reloadWithWriterMs=durations[1],windows=windows,outage=outage,
                                   exit='B',pid=standalone['pid'],ifindex=original)
            self.idle()
            vm.raw('reload')
            fixed=vm.call('contended')
            assert fixed['result']=='reconciled' and fixed['pid']==active['pid'] and fixed['active']==active['active']
            self.fw4=True
            self.wan=vmguard.wan(self,active,original)
            stable=vm.call('slowRecover')
            assert not stable.get('error') and not stable.get('networkPending') and stable['result']=='reconciled'
            assert all(stable[key]==active[key] for key in ('active','pid','started','generation'))
            assert original==int(vm.raw('ifindex'))
            self.liveRecovery=dict(waitedForApply=True,coalesced=True,stopRejectedWhileBusy=True,observed='firewall_failed',
                                   result=stable['result'],pid=stable['pid'],ifindex=original)
            return True
        if method in ('crash','crashStop','stopImmediate','stopRespawn'):
            before=self.active()
            if method=='crash':
                stale=int(vm.raw('staleDNS'))
            result=vm.raw(method,before['pid'])
            if method!='crash':
                receipt=json.loads(result)
                assert receipt['order']==method
                receipt['pid']=before['pid']
                path=vm.args.logs/f'stop-{vm.arch}-{vm.version}-{method}.json'
                path.write_text(json.dumps(receipt)+'\n')
                def stopped():
                    state=vm.call('status')
                    return not any(state.get(k) for k in ('running','enabled','jobBusy','applyBusy'))
                lab.until(stopped,45)
                vm.raw('disabledRecover')
                assert stopped(), 'interface event restarted a disabled service'
                assert vm.raw('dns')==self.prior
                snapshot=vm.raw('snapshot')
                assert not any(x in snapshot for x in ['network-journal','obhod_native','obhod_dns_guard','obhod-tun'])
                assert sorted(snapshot.split('--service')[0].splitlines())==sorted(self.before.split('--service')[0].splitlines())
                receipt.update(stopped=True,restoredDNS=True,disabledRecover=True,ownership=True)
                self.stops.append(receipt)
                path.write_text(json.dumps(receipt)+'\n')
                self.stopReply=('lost' if any(not s['valid'] for s in self.stops)
                                else 'confirmed' if all(s['ok'] for s in self.stops) else 'rejected')
                return True
            after=self.active(before['pid'])
            assert int(result)==int(vm.raw('ifindex')),('TUN replaced during simulated slow fw4',result)
            fixed=int(vm.raw('dnsPID'))
            assert fixed!=stale
            self.dnsJail=dict(stale=stale,restored=fixed)
            self.startLock=dict(heldSeconds=5,ifindex=int(result))
            assert after['active']==before['active'] and after.get('pending')==before.get('pending')
            return after
        if method=='boot':
            if vm.upgrade:
                for target in ('A', 'B'):
                    vm.upgrade.switch(self, target, 'B', pending=True)
            before=self.active()
            vm.reboot()
            after=self.active()
            assert after['active']==before['active'] and after.get('pending')==before.get('pending')
            state=self.idle()
            assert state['running'] and not state.get('error'),('boot failed',state.get('error'))
            assert json.loads(state['nativeStatus'])['pid']==after['pid']
            self.dnsJail['boot']=int(vm.raw('dnsPID'))
            return True
        if method=='installLegacy':
            assert not vm.call('status')['enabled']
            vm.raw(method)
            return True
        if method=='stopReport':
            assert [r['order'] for r in self.stops]==['crashStop','stopImmediate','stopRespawn']
            return dict(stops=self.stops,arch=vm.arch,ramMiB=vm.args.ram,packages=vm.digests,clocks=vm.end_clock(),
                        coreSHA=vm.binary,kernelSHA=sha(vm.kernel),boots=vm.boots)
        if method=='legacyTraffic':
            st=vm.call('status')
            assert st['running'] and st['backend']=='sing-box'
            before=len(self.events)
            tun.request(data,timeout=15)
            assert (data,'VLESS','198.51.100.77',8443) in self.events[before:]
            assert 'obhod_native' not in vm.raw('snapshot')
            return True
        if method=='finish':
            state=vm.call('status')
            assert not state['enabled'] and not state['running']
            assert vm.raw('dns')==self.prior
            final=vm.raw('snapshot')
            assert not any(x in final for x in ['obhod_native','obhod_dns_guard','obhod-tun','network-journal'])
            before=sorted(self.before.split('--service')[0].splitlines())
            after=sorted(final.split('--service')[0].splitlines())
            assert after==before,('routes, rules or tables changed',before,after)
            assert self.direct.protected==0
            if vm.upgrade:
                vm.upgrade.finish()
            return dict(events=self.events,probes=self.routed,restored=True,before=self.before,after=final,
                        directDNS=dict(protected=self.direct.protected,unprotected=self.direct.queries,lanIPv4=True,lanIPv6=True),
                        vm=dict(boots=vm.boots,clocks=vm.end_clock(),arch=vm.arch,ramMiB=vm.args.ram,kernelSHA=sha(vm.kernel),packages=vm.digests,
                                coreSHA=vm.binary,wanCycle=True,wan=self.wan,firewallRestart=True,firewallContention=self.fw4,
                                respawnContention=self.startLock,crashStopReply=self.stopReply,stopOrders=self.stops,dnsJail=self.dnsJail,
                                liveRecovery=self.liveRecovery,disabledRecovery=True,firewallOnly=self.firewallOnly))
        return vm.call(method,data)

    def run(self):
        vm=self.sys
        self.before=vm.raw('snapshot')
        self.prior=vm.raw('dns')
        print(json.dumps(dict(ok=True,value=dict(vm=True,version=vm.version,links=self.links().splitlines(),url=self.url,
                    release=vm.raw('release'),services=vm.raw('services').splitlines()))),flush=True)
        for line in sys.stdin:
            q=json.loads(line)
            if q['method']=='close':
                return
            started=time.monotonic()
            answer=self.cmd(q['method'],q.get('data'))
            elapsed=time.monotonic()-started
            if elapsed>5:
                print('Slow guest RPC',q['method'],round(elapsed,2),'s',file=sys.stderr)
            print(json.dumps(dict(ok=True,value=answer)),flush=True)
        raise RuntimeError('LuCI test ended before confirmation')

def parser():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('binary',type=Path)
    ap.add_argument('--tools',type=Path,default=lab.TOOLS)
    ap.add_argument('--version',choices=KERNELS,required=True)
    ap.add_argument('--arch',choices=VM_TARGETS,default='amd64')
    ap.add_argument('--stdio',action='store_true')
    ap.add_argument('--legacy',type=Path)
    ap.add_argument('--peer',type=Path,help='Test the installed binary against a reference peer inside the private namespace')
    ap.add_argument('--router-check',type=Path,help='Run the standalone loopback check in the disposable guest')
    ap.add_argument('--cases',nargs='+',default=[])
    ap.add_argument('--tls-variants',action="store_true")
    ap.add_argument('--packages',type=Path,required=True)
    ap.add_argument('--agent',type=Path,required=True)
    ap.add_argument('--logs',type=Path,required=True)
    ap.add_argument('--profile',default='router')
    ap.add_argument('--ram',type=int,default=192)
    return ap.parse_args()

def main():
    args=parser()
    lab.isolate()
    with contextlib.ExitStack() as stack:
        vm=VM(stack,args)
        scen=Scenario(vm,lab.router.command,None,args)
        if args.router_check:
            assert not args.stdio and not args.peer
            check=vm.dir/'router-check'
            shutil.copyfile(args.router_check,check)
            check.chmod(0o755)
            write(vm.dir/'snapshot', '#!/bin/sh\nexec /root/lab/router-check --loopback\n')
        vm.start()
        if args.router_check:
            initial=vm.call('status')
            assert not initial['running'] and not initial['enabled']
            before=vm.raw('dns')
            report=vm.call('snapshot')
            assert report['result']=='PASS' and report['arch']==args.arch and report['binary']==vm.binary
            assert report['events']==['A/large','B/new','B/rejected','A/rollback'] and report['direct']==0
            assert report['sha256']==hashlib.sha256(bytes(range(256))*8192).hexdigest()
            final=vm.call('status')
            assert not final['running'] and not final['enabled'] and vm.raw('dns')==before
            vm.finish()
            report.update(version=vm.version,checkSHA=sha(args.router_check),packages=vm.digests,boots=vm.boots)
            print(json.dumps(report,indent=2))
            return
        if args.peer:
            assert not args.stdio and not vm.call('status')['running']
            failed=[]
            suite=importlib.import_module('protocol-lab')
            report=suite.run(str(args.binary),str(args.peer),args.cases,failed,vm=vm,tls_variants=args.tls_variants)
            assert not vm.call('status')['running']
            vm.finish()
            print(json.dumps(report,indent=2))
            return_code=1 if failed else 0
            raise SystemExit(return_code)
        if args.stdio:
            try:
                scen.run()
                vm.finish()
            except Exception as exc:
                print('Last exits',scen.events[-8:],file=sys.stderr)
                if not isinstance(exc,TimeoutError) or 'serial' not in str(exc):
                    with contextlib.suppress(Exception):
                        print(vm.raw('counters'),file=sys.stderr)
                        print(vm.raw('snapshot')[-2500:],file=sys.stderr)
                raise
            return
        print(vm.raw('snapshot'))
        print(vm.call('status').get('backend'))
        vm.reboot()
        print(vm.raw('snapshot'))
        vm.finish()

if __name__=='__main__':
    main()
