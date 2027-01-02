#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline OpenWrt lab. Requires root in a Linux test environment with TUN and unshare.
Only the two pinned stock x86_64 archives are accepted. Never targets a real router.
"""
import argparse
import base64
import contextlib
import hashlib
import importlib
import json
import os
import pathlib
import ssl
import uuid
import threading
import http.server
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOLS = ROOT / '.tmp/openwrt-tools'
sys.path.insert(0, str(ROOT / 'scripts'))
pack = importlib.import_module('build-openwrt-packages')
router = importlib.import_module('router-lab')
tun = router.tun
ROOTFS = {
    '24.10.4': ('rootfs-24.10.4.tar.gz', 'e7f8ab84eef55c7eb23492de7b0517dbc23fbedaa4abbb680fe64720c309dc03'),
    '25.12.6': ('rootfs.tar.gz', '55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4'),
}
BASE = '/usr/libexec/obhod'
RUN = '/var/run/obhod'

def isolate():
    # No setup at all until all three new namespaces exist.
    ns = ','.join(str(os.stat('/proc/self/ns/'+k).st_ino) for k in ('mnt','net','pid'))
    parent = os.environ.get('OBHOD_LAB_PARENT')
    if not parent:
        env = dict(os.environ, OBHOD_LAB_PARENT=ns)
        os.execvpe('unshare', ['unshare','-m','-n','-p','-f','--mount-proc',sys.executable,*sys.argv], env)
    if (os.getpid() != 1 or os.geteuid() or not __debug__ or
        socket.if_nameindex() != [(1, 'lo')] or len(parent.split(',')) != 3 or
        any(a==b for a,b in zip(parent.split(','), ns.split(',')))):
        raise SystemExit('Refusing to run outside a private mount, PID and network namespace')
    # unshare may ignore TERM. The lab's children must still shut down normally.
    signal.signal(signal.SIGTERM,signal.SIG_DFL)
    signal.signal(signal.SIGINT,signal.default_int_handler)
    tun.ip('link','set','lo','up')

def until(func, timeout=12):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        if answer:=func():
            return answer
        time.sleep(.1)
    raise TimeoutError('lab condition timed out')

def cleanup_process(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

class System:
    def __init__(self, stack, args):
        image,expected=ROOTFS[args.version]
        archive=args.tools/image
        assert hashlib.sha256(archive.read_bytes()).hexdigest()==expected,'unverified rootfs'
        self.stack=stack
        self.root=root=pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='obhod-lab-',dir='/tmp')))
        self.version=args.version
        self.env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin', 'HOME':'/root', 'LC_ALL':'C', 'TZ':'UTC'}
        self.log=stack.enter_context(tempfile.TemporaryFile())
        self.env['SSL_CERT_FILE']='/etc/ssl/certs/lab.pem'
        self.prefix=['chroot',str(root)]
        subprocess.run(['tar','-xzf',archive,'-C',root],check=True)
        assert (root/'var').resolve()==root/'tmp'
        for sub in ('tmp/run/ubus','tmp/run/obhod','tmp/lock','tmp/log','tmp/state','tmp/.uci','tmp/resolv.conf.d','tmp/hosts','dev/net','etc/obhod','etc/ssl/certs'):
            (root/sub).mkdir(parents=True,exist_ok=True)
        (root/'tmp/run/obhod').chmod(0o700)
        (root/'etc/obhod').chmod(0o700)
        # Never bind the host /dev, /proc or /sys tree into the fixture.
        for path,major,minor in (('null',1,3),('zero',1,5),('random',1,8),('urandom',1,9),('net/tun',10,200)):
            dev=root/'dev'/path
            os.mknod(dev,stat.S_IFCHR|0o666,os.makedev(major,minor))
            dev.chmod(0o666)
        for path,target in (('fd','/proc/self/fd'),('stdin','fd/0'),('stdout','fd/1'),('stderr','fd/2')):
            (root/'dev'/path).symlink_to(target)
        for path,kind in (('proc','proc'),('sys','sysfs')):
            mp=root/path
            mp.mkdir(exist_ok=True)
            subprocess.run(['mount','-t',kind,'-o','ro,nosuid,nodev,noexec',kind,mp],check=True)
            stack.callback(subprocess.run,['umount','-l',mp],check=True)
        for package in ('obhod','luci-app-obhod'):
            for name,(data,mode) in pack.source_files(package).items():
                self.write(name,data,mode)
        self.write('usr/bin/obhod-core',args.binary.read_bytes(),0o755)
        # ujail cannot pivot_root from a nested chroot. Keep the real procd
        # instance, generated configuration, unprivileged account and daemon.
        dns_init='etc/init.d/dnsmasq'
        source=(root/dns_init).read_bytes()
        assert b'procd_add_jail dnsmasq' in source
        self.write(dns_init,b''.join(line for line in source.splitlines(True)
            if not line.lstrip().startswith(b'procd_add_jail')),0o755)
        self.shell('uci set obhod.main.enabled=0; uci commit obhod; uci set dhcp.@dnsmasq[0].localservice=0; uci commit dhcp')
        self.prior_dns=self.shell('uci -q show dhcp')
        self.start('/sbin/ubusd')
        until(lambda:self.shell('ubus list 2>/dev/null || true').strip() or (root/'tmp/run/ubus/ubus.sock').exists())
        self.start('/sbin/procd')
        until(lambda:'service' in self.shell('ubus list'))
        self.start('/sbin/rpcd')
        until(lambda:'obhod' in self.shell('ubus list'))
        self.shell('ucode -c /usr/libexec/obhod/inspect.uc -o /dev/null')
        self.shell('/etc/init.d/dnsmasq start')
        self.dns_state=self.shell("ubus call service list '{\"name\":\"dnsmasq\"}'")
        time.sleep(.35)
        if ':0035 ' not in self.shell('cat /proc/net/udp'):
            print(self.shell('cat /var/etc/dnsmasq.conf.*; /usr/sbin/dnsmasq --test -C /var/etc/dnsmasq.conf.*; ubus call service list | grep -A 13 dnsmasq',check=False)[:1800],file=sys.stderr)
            raise RuntimeError('dnsmasq is not listening')
    def write(self,name,data,mode=0o600):
        p=self.root/name
        assert self.root in p.resolve().parents
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)
    def start(self,*args):
        proc=subprocess.Popen(self.prefix+list(args),stdin=subprocess.DEVNULL,stdout=self.log,stderr=self.log,env=self.env)
        self.stack.callback(cleanup_process,proc)
        return proc
    def run(self,*args,data='',check=True,timeout=40):
        p=subprocess.run(self.prefix+list(args),input=data,stdout=subprocess.PIPE,stderr=self.log,env=self.env,text=True,timeout=timeout)
        if check and p.returncode:
            raise RuntimeError(f'{args[0]} {args[1][:50] if len(args)>1 else ""}: {p.returncode} {p.stdout[:240]}')
        return p.stdout
    def shell(self,cmd,**kw):
        return self.run('/bin/sh','-ec',cmd,**kw)
    def call(self,method,payload=None):
        assert method in ['status','upload','apply','subscription','service','start','stop','interfaces','coreVersions','coreSizes','logs','clearLogs','diagnose','diagnostics']
        args=json.dumps(payload or {},ensure_ascii=False,separators=(',',':'))
        if not payload:
            return json.loads(self.run('/bin/ubus','-t','45','call','obhod',method))
        # stdin goes to the same executable that rpcd invokes, including uploads.
        return json.loads(self.run('/usr/libexec/rpcd/obhod','call',method,data=args))
    def info(self):
        return dict(version=self.version,release=self.shell('cat /etc/openwrt_release'),services=self.shell('ubus list').splitlines(),live=self.shell("ps w | grep '[d]nsmasq' || true"),
                dnsmasq=json.loads(self.dns_state),status=self.call('status'))
    def show_error(self):
        print(self.shell('cat /var/run/obhod/error /var/run/obhod/native-start.json 2>/dev/null || true; ubus call service list \'{"name":"obhod"}\' || true; ps w',check=False)[-2500:],file=sys.stderr)
        print(os.pread(self.log.fileno(),4096,max(0,os.fstat(self.log.fileno()).st_size-4096)).decode(errors='replace'),file=sys.stderr)

class VlessExit(router.RouterExit):
    """Small independent TCP VLESS fixture. Only synthetic UUIDs from this run."""
    reject_b = threading.Event()

    def handle(self):
        s=self.request
        s.settimeout(18)
        h=router.exact(s,18)
        assert h[0]==0 and h[1:17] in self.users and h[17]==0
        target=router.exact(s,4)
        assert target[0]==1, 'fixture expects TCP'
        port=int.from_bytes(target[1:3],'big')
        kind={1:1,2:3,3:4}[target[3]]
        if kind==3:
            name=router.exact(s,router.exact(s,1)[0]).decode()
        else:
            name=socket.inet_ntop(socket.AF_INET if kind==1 else socket.AF_INET6,router.exact(s,4 if kind==1 else 16))
        self.server.events.append((self.server.name,'VLESS',name,port))
        if self.server.name == 'B' and self.reject_b.is_set() and (name, port) == tun.TARGET:
            return
        s.sendall(b'\0\0')
        if port==443 and name=='www.gstatic.com':
            # A legacy connectivity check. Handled entirely inside the isolated lab.
            with self.tls.wrap_socket(s,server_side=True) as stream:
                request=stream.makefile('rb')
                line=request.readline()
                if line:
                    assert line.startswith((b'GET /',b'HEAD /'))
                    http.client.parse_headers(request)
                    stream.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
        elif port in (443,853):
            self.tls_dns(s,(name,port))
        else:
            # The browser runs several serial RPCs plus a subscription
            # refresh while the transfer is held, sometimes under TCG.
            router.send_http(s,self.server.name,self.server.gate,hold_timeout=240)

class Feed(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass
    def do_GET(self):
        value=self.server.payload.get(self.path,b'')
        self.server.received.append(self.path)
        self.send_response(200 if value else 404)
        self.send_header('Content-Length',str(len(value)))
        self.end_headers()
        self.wfile.write(value)

class Scenario:
    def __init__(self,root,lan,wan,args):
        self.sys=root
        self.lan,self.wan=lan,wan
        self.events=[]
        self.seq=0
        self.legacy=args.legacy
        self.held=None
        self.gate=threading.Event()
        stack=root.stack
        scratch=pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert,key=scratch/'ca.pem',scratch/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=resolver.lab','-addext','subjectAltName=DNS:resolver.lab,IP:127.0.0.1,IP:10.12.0.2,IP:198.51.101.53,IP:8.8.8.8,IP:1.1.1.1,DNS:dns.google,DNS:cloudflare-dns.com,DNS:www.gstatic.com',
            '-keyout',key,'-out',cert],check=True,stderr=subprocess.DEVNULL)
        root.write('etc/ssl/certs/lab.pem',cert.read_bytes(),0o644)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert,key)
        VlessExit.tls=tls
        self.users=[uuid.uuid4(),uuid.uuid4()]
        VlessExit.users={x.bytes for x in self.users}
        self.host=getattr(root,'bind','127.0.0.1')
        self.exits=[router.serve(stack,VlessExit,n,self.events,self.gate,self.host) for n in 'AB']
        stack.callback(self.gate.set)
        feed=self.feed=stack.enter_context(http.server.ThreadingHTTPServer((self.host,0),Feed))
        feed.received=[]
        self.url=f'https://{self.host}:{feed.server_port}/feed'
        feed.payload={'/feed':self.links().encode(),'/list.json':b'{"version":3,"rules":[{"domain_suffix":["from-list.test"]}]}'}
        feed.payload['/site.srs']=base64.b64decode((ROOT/'obhod-core/testdata/destinations.srs.b64').read_bytes())
        feed.socket=tls.wrap_socket(feed.socket,server_side=True)
        threading.Thread(target=feed.serve_forever,args=(.05,),daemon=True).start()
        stack.callback(feed.shutdown)
        self.initial=router.snap()
        self.routed=[]
    def links(self,swap=False):
        return '\n'.join(f'vless://{user}@{self.host}:{self.exits[i^int(swap)][1]}?security=none&type=tcp#{name}'
                         for i,(name,user) in enumerate(zip('AB',self.users)))
    def probe(self,expected):
        before=len(self.events)
        tun.request(expected)
        assert (expected,'VLESS','198.51.100.77',8443) in self.events[before:],self.events[before:]
        actual=self.lan(sys.executable,router.__file__,'client','tcp','198.51.100.77',expected).strip()
        assert actual==expected
        self.seq+=1
        address=router.dns.lookup(('127.0.0.1',53),f'r{self.seq}.lab.example.org')
        assert address.startswith('198.18.'),address
        assert self.lan(sys.executable,router.__file__,'client','tcp',address,expected).strip()==expected
        assert '127.0.0.1#1053' in self.sys.shell("uci -q get dhcp.@dnsmasq[0].server")
        status=self.sys.call('status')
        proc=json.loads(status['nativeStatus'])
        assert proc['pid'] and status['running'] and status['backend']=='native'
        idx=socket.if_nametoindex('obhod-tun')
        self.routed.append(dict(exit=expected,ifindex=idx,address=address,core=proc,route=status['routeName']))
        return self.routed[-1]
    def cmd(self,method,data):
        s=self.sys
        if method=='read':
            assert data in ('/etc/obhod/settings.json','/etc/obhod/defaults.json')
            return s.run('cat',data,check=False)
        if method=='hold':
            assert self.held is None
            self.gate.clear()
            self.held=tun.request(data,True,timeout=20)
            self.held[0].settimeout(30)
            self.held_since=time.monotonic()
            return len(self.held[2])
        if method=='release':
            elapsed=time.monotonic()-self.held_since
            self.gate.set()
            sock,response,head=self.held
            body=head+response.read()
            response.close()
            sock.close()
            self.held=None
            assert body==router.DATA
            return dict(sha256=hashlib.sha256(body).hexdigest(),size=len(body),heldSeconds=round(elapsed,3))
        if method=='probe':
            return self.probe(data)
        if method=='state':
            cfg=s.root/'etc/obhod/settings.json'
            return dict(saved=cfg.stat().st_mtime_ns,
                state=(s.root/s.shell('cat /var/run/obhod/native.state').lstrip('/')).stat().st_mtime_ns)
        if method=='feed':
            self.feed.payload['/feed']={'bad':b'vless://not-valid','missing':self.links().splitlines()[0].encode(),
                'swap':self.links(True).encode(),'normal':self.links().encode()}[data]
            s.shell("printf 0 > /var/run/obhod/subscription-next; /usr/libexec/obhod/subscription-refresh tick")
            until(lambda:not (s.root/'tmp/lock/obhod-job.lock').exists(),20)
            state=s.call('status')
            assert state['jobAction']=='subscription-refresh' and state['subscriptionState'] in ['done','error'],state
            return state['subscriptionMessage']
        if method=='refreshLists':
            before=s.call('status')
            initial=json.loads(before['nativeStatus'])
            assert self.lan(sys.executable,router.__file__,'client','tcp','203.0.113.3','B').strip()=='B'
            assert self.lan(sys.executable,router.__file__,'client','tcp','2001:db8:5::4','B').strip()=='B'
            cache=s.root/'tmp/run/obhod/native-lists'
            path,=cache.glob('*.json')
            original=path.read_bytes()
            for body in (b'{"version":3,',b'{"version":3,"rules":[{"ip_cidr":["198.51.102.0/24"]}]}'):
                self.feed.payload['/list.json']=body
                os.utime(path,(1,1))
                s.run(BASE+'/subscription-refresh','tick')
                until(lambda:not (s.root/'tmp/lock/obhod-job.lock').exists(),20)
                observed=s.call('status')
                assert observed['jobAction']=='native-lists',observed
                current=json.loads(observed['nativeStatus'])
                assert current['pid']==initial['pid'] and before['nativeRevision']==observed['nativeRevision']
                if body.endswith(b','):
                    assert observed['jobState']=='error' and path.read_bytes()==original and current['generation']==initial['generation'],observed
                else:
                    assert observed['jobState']=='done' and path.read_bytes()==body and current['generation']==initial['generation']+1,observed
                    assert self.lan(sys.executable,router.__file__,'client','tcp','198.51.102.7','B').strip()=='B'
            return dict(srs=True,malformedRejected=True,samePath=True,applied=current['generation'])
        if method=='reload':
            router.nft('delete table inet fw4')
            router.fw4()
            s.run('/etc/init.d/obhod','reload')
            s.run(BASE+'/control','recover')
            return True
        if method in ('crash','crashStop'):
            before=json.loads(s.call('status')['nativeStatus'])
            pid=before['pid']
            assert pid>1 and os.path.samefile(f'/proc/{pid}/exe',s.root/'usr/bin/obhod-core')
            os.kill(pid,signal.SIGKILL)
            if method=='crashStop':
                until(lambda:not (s.root/'tmp/run/obhod/ready').exists())
                assert (s.root/'tmp/run/obhod/network-obhod-tun.json').exists()
                assert s.call('stop')['ok']
                assert not (s.root/'tmp/run/obhod/network-obhod-tun.json').exists()
                assert 'obhod_native' not in router.snap()['nft']
                return True
            def restarted():
                current=s.call('status')
                if current.get('running'):
                    after=json.loads(current['nativeStatus'])
                    if before['pid']!=after['pid']:
                        return after
            after=until(restarted,35)
            assert after['active']==before['active'] and after.get('pending')==before.get('pending')
            return after
        if method=='boot':
            s.run('/etc/init.d/obhod','shutdown')
            assert s.shell('uci -q show dhcp')==s.prior_dns
            s.run('/etc/init.d/obhod','boot')
            return True
        if method=='installLegacy':
            assert not s.call('status')['enabled'] and self.legacy
            s.write('usr/bin/sing-box',self.legacy.read_bytes(),0o755)
            return True
        if method=='finish':
            state=s.call('status')
            assert not state['enabled'] and not state['running']
            assert s.shell('uci -q show dhcp')==s.prior_dns
            final=router.snap()
            for key in self.initial:
                if key!='nft':
                    assert sorted(self.initial[key].splitlines())==sorted(final[key].splitlines()),(key,self.initial[key],final[key])
            assert all(x not in final['nft'] for x in ['owner_','obhod_native','obhod_dns_guard'])
            return dict(events=self.events,probes=self.routed,restored=True,after=final)
        return s.call(method,data)
    def run(self):
        print(json.dumps(dict(ok=True,value=dict(version=self.sys.version,links=self.links().splitlines(),url=self.url,
                    release=self.sys.shell('cat /etc/openwrt_release'),services=self.sys.shell('ubus list').splitlines()))),flush=True)
        for line in sys.stdin:
            q=json.loads(line)
            if q['method']=='close':
                return
            answer=self.cmd(q['method'],q.get('data'))
            print(json.dumps(dict(ok=True,value=answer)),flush=True)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('binary',type=pathlib.Path)
    ap.add_argument('--tools',type=pathlib.Path,default=TOOLS)
    ap.add_argument('--version',choices=ROOTFS,required=True)
    ap.add_argument('--stdio',action='store_true')
    ap.add_argument('--legacy',type=pathlib.Path)
    args=ap.parse_args()
    isolate()
    with contextlib.ExitStack() as stack:
        lan=router.peer(stack,'br-lan',11)
        wan=router.peer(stack,'wan0',12)
        for key in ('ipv4/ip_forward','ipv6/conf/all/forwarding'):
            pathlib.Path('/proc/sys/net/'+key).write_text('1')
        tun.ip('route','add','default','via','10.12.0.2','dev','wan0')
        tun.ip('-6','route','add','default','via','fd00:12::2','dev','wan0')
        tun.ip('route','add','blackhole','192.0.2.0/28','table','333')
        tun.ip('rule','add','priority','9170','to','192.0.2.0/28','lookup','333')
        router.fw4()
        sysroot=System.__new__(System)
        try:
            sysroot.__init__(stack,args)
            if args.stdio:
                scenario=Scenario(sysroot,lan,wan,args)
                scenario.run()
            else:
                print(json.dumps(sysroot.info()),flush=True)
        except Exception:
            if 'scenario' in locals():
                print(scenario.events[-12:],file=sys.stderr)
            if hasattr(sysroot,'prefix'):
                sysroot.show_error()
            raise

if __name__=='__main__':
    main()
