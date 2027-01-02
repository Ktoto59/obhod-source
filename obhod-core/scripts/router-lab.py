#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run with unshare -n. Three isolated networks. No host namespace mutations."""
import contextlib
import hashlib
import http.client
import importlib
import json
import os
import pathlib
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from accept import DATA, LO, Runner, endpoint, exact, port, send_http, serve
dns = importlib.import_module('dns-lab')
tun = importlib.import_module('tun-lab')

def command(*argv, data=None):
    return subprocess.check_output(argv, input=data, text=True, timeout=12)

def nft(data):
    return command("nft", "-f", "-", data=data)

def peer(stack, name, prefix):
    holder = subprocess.Popen(["unshare", "-n", "sh", "-c", "echo ready; exec sleep 180"], stdout=subprocess.PIPE)
    stack.callback(holder.wait)
    stack.callback(holder.terminate)
    assert holder.stdout.readline().strip() == b"ready"
    assert os.stat(f"/proc/{holder.pid}/ns/net").st_ino != os.stat('/proc/self/ns/net').st_ino
    enter = ["nsenter", "-t", str(holder.pid), "-n"]
    def inside(*argv):
        return command(*enter, *argv)
    tun.ip('link', 'add', name, 'type','veth','peer','name',name+'p')
    tun.ip('link','set',name+'p','netns',str(holder.pid))
    tun.ip('link','set',name,'up')
    inside('ip','link','set','lo','up')
    inside('ip','link','set',name+'p','up')
    tun.ip('addr','add',f'10.{prefix}.0.1/24','dev',name)
    tun.ip('-6','addr','add',f'fd00:{prefix}::1/64','dev',name,'nodad')
    inside('ip','addr','add',f'10.{prefix}.0.2/24','dev',name+'p')
    inside('ip','-6','addr','add',f'fd00:{prefix}::2/64','dev',name+'p','nodad')
    if name!='wan0':
        inside('ip','route','add','default','via',f'10.{prefix}.0.1')
        inside('ip','-6','route','add','default','via',f'fd00:{prefix}::1')
    else:
        inside('ip','route','add','blackhole','default')
        inside('ip','-6','route','add','blackhole','default')
    return inside

def decode(s,kind):
    length={1:4,4:16}.get(kind)
    if length:
        name=socket.inet_ntop(socket.AF_INET if kind==1 else socket.AF_INET6, exact(s,length))
    else:
        assert kind==3
        name=exact(s,exact(s,1)[0]).decode()
    return name,int.from_bytes(exact(s,2),'big')

class RouterExit(socketserver.BaseRequestHandler):
    def tls_dns(self,s,addr):
        with self.tls.wrap_socket(s,server_side=True) as stream:
            if addr[1]==853:
                query=exact(stream,int.from_bytes(exact(stream,2),'big'))
            else:
                with stream.makefile('rb') as f:
                    line=f.readline()
                    if not line: # Canceled TLS connection before a DNS request.
                        return
                    assert line==b'POST /dns-query HTTP/1.1\r\n', line[:96]
                    headers=http.client.parse_headers(f)
                    query=exact(f,int(headers['Content-Length'])) if hasattr(f,'recv') else f.read(int(headers['Content-Length']))
            if b'delayed' in query:
                time.sleep(1.5)
            result=dns.answer(query)
            self.server.events.append((self.server.name,"DoT" if addr[1]==853 else "DoH",addr[0]))
            if addr[1]==853:
                stream.sendall(len(result).to_bytes(2,'big')+result)
            else:
                stream.sendall(f'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(result)}\r\nConnection: close\r\n\r\n'.encode()+result)

    def handle(self):
        s=self.request
        s.settimeout(18)
        assert exact(s,3)==b'\5\1\0'
        s.sendall(b'\5\0')
        h=exact(s,4)
        addr=decode(s,h[3])
        if h[1]==1:
            self.server.events.append((self.server.name,"TCP",addr[0]))
            s.sendall(b'\5\0\0'+endpoint(self.server.server_address))
            if addr[1] in (443,853):
                self.tls_dns(s,addr)
                return
            send_http(s,self.server.name,self.server.gate)
            return
        assert h[1]==3
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.bind((LO,0))
            s.sendall(b'\5\0\0'+endpoint(udp.getsockname()))
            while True:
                ready=select.select([s,udp],[],[],25)[0]
                if not ready or s in ready:
                    return
                frame,client=udp.recvfrom(65535)
                offset=10 if frame[3]==1 else 22 if frame[3]==4 else 7+frame[4]
                payload=frame[offset:]
                serverport=int.from_bytes(frame[offset-2:offset],'big')
                if serverport==17553:
                    self.server.events.append((self.server.name,"DNS",frame[3]))
                    if b'delayed' in payload:
                        time.sleep(1.5)
                    payload=dns.answer(payload)
                elif serverport==3478 and payload[:8]==bytes.fromhex("000100002112a442"):
                    self.server.events.append((self.server.name,"STUN",serverport))
                    payload=bytes.fromhex('010100002112a442')+payload[8:]
                else:
                    self.server.events.append((self.server.name,"UDP",serverport))
                    payload=self.server.name.encode()+payload
                udp.sendto(frame[:offset]+payload,client)

def in_lan(action,dest,token):
    addr=(dest,53)
    family=socket.AF_INET6 if ':' in dest else socket.AF_INET
    if action=='dns':
        kind=28 if family==socket.AF_INET6 else 1
        with socket.socket(family,socket.SOCK_DGRAM) as sock:
            query=dns.question(token,kind)
            sock.settimeout(6)
            sock.sendto(query,addr)
            wire,remote=sock.recvfrom(4096)
            assert remote[:2]==addr and wire[:2]==query[:2]
            if wire[3]&15:
                print('rcode',wire[3]&15)
            else:
                print(socket.inet_ntop(family,wire[-(16 if kind==28 else 4):]))
    elif action=='tcpdns':
        print(dns.lookup(addr,token,tcp=True))
    elif action=='tcp':
        with socket.create_connection((dest,8443),4) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: domain.test\r\nConnection: close\r\n\r\n")
            res=http.client.HTTPResponse(s)
            res.begin()
            assert res.read()==token.encode(),res.getheaders()
            print(res.getheader('X-Exit'))
    elif action=='stun':
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(4)
            sock.sendto(dns.question('delayed.test'),addr)
            time.sleep(.08)
            msg=bytes.fromhex('000100002112a442')+b'012345678901'
            sock.sendto(msg,(dest,3478))
            response,remote=sock.recvfrom(4096)
            assert remote==(dest,3478) and response==b'\x01\x01'+msg[2:],(response,remote)
            wire,remote=sock.recvfrom(4096)
            assert remote==addr and socket.inet_ntoa(wire[-4:]).startswith('198.18.')
            print('STUN before delayed DNS')
    elif action=='send':
        with socket.socket(family,socket.SOCK_DGRAM) as s:
            s.sendto(b'wan-probe',(dest,int(token)))
    elif action=='other':
        # Experimental IP protocol 253 in this empty lab network only.
        with socket.socket(family,socket.SOCK_RAW,253) as s:
            s.sendto(b'other-protocol',(dest,0))

def snap():
    deadline=time.monotonic()+5
    while tun.ip('-6','addr','show','tentative').strip():
        assert time.monotonic()<deadline,'IPv6 DAD did not settle'
        time.sleep(.05)
    return {**tun.snapshot(),"nft":command('nft','list','ruleset')}

def fw4():
    nft('''table inet fw4 {
 chain input { type filter hook input priority 0; policy accept; }
 chain forward { type filter hook forward priority 0; policy drop;
   oifname "wan0" accept
 }
}''')

def lab(binary):
    tun.check_isolation()
    events,gate=[],threading.Event()
    with contextlib.ExitStack() as stack:
        lan=peer(stack,'br-lan',11)
        wan=peer(stack,'wan0',12)
        guest=peer(stack,'guest',13)
        for key in ('ipv4/ip_forward','ipv6/conf/all/forwarding'):
            pathlib.Path('/proc/sys/net/'+key).write_text('1')
        tun.ip('route','add','default','via','10.12.0.2','dev','wan0')
        tun.ip('-6','route','add','default','via','fd00:12::2','dev','wan0')
        tun.ip('route','add','blackhole','192.0.2.0/28','table','333')
        tun.ip('rule','add','priority','9170','to','192.0.2.0/28','lookup','333')
        fw4()
        nft('''table inet lab {
 chain watch { type filter hook postrouting priority 110; policy accept;
   oifname "wan0" meta nfproto ipv4 meta l4proto { tcp, udp } th dport { 53, 443, 853, 17553 } counter comment "dns4"
   oifname "wan0" meta nfproto ipv6 meta l4proto { tcp, udp } th dport { 53, 443, 853, 17553 } counter comment "dns6"
   oifname "wan0" udp dport 8888 counter comment "control"
   oifname "wan0" meta l4proto 253 counter comment "other"
 }
}''')
        def counts():
            lines=command('nft','list','table','inet','lab').splitlines()
            return {x.split('"')[-2]:int(x.split('counter packets ')[1].split()[0]) for x in lines if 'counter packets' in x}
        def client(action,dest,value='',inside=lan):
            return inside(sys.executable,__file__,'client',action,dest,value).strip()
        client('send','203.0.113.5','8888')
        client('send','2001:db8::5','8888')
        assert counts()['control']==2,counts()
        client('other','198.51.100.77')
        assert counts()['other']==1,counts()
        before=snap()
        folder=stack.enter_context(tempfile.TemporaryDirectory())
        cert,key=folder+'/ca.pem',folder+'/private.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-subj','/CN=resolver.lab','-addext','subjectAltName=DNS:resolver.lab',
                        '-keyout',key,'-out',cert],check=True,stderr=subprocess.DEVNULL)
        os.environ['SSL_CERT_FILE']=cert
        RouterExit.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        RouterExit.tls.load_cert_chain(cert,key)
        runner=Runner(binary,folder)
        exits={n:serve(stack,RouterExit,n,events,gate) for n in 'AB'}
        def config(rev,base,node,extra='198.51.100.0/24',dead=False):
            dnsserver=(dict(protocol="https",server="198.51.101.53",serverName="resolver.lab",port=443,path="/dns-query")
                       if node=='A' else dict(protocol="tls",server="2001:db8:5::53",serverName="resolver.lab",port=853))
            return dict(schema=1,revision=rev,base=base,mode='tun',listen='127.0.0.1:22080',final='direct',
                dns=dict(listen='127.0.0.1:1053',direct=[dnsserver],proxy=[dnsserver],ttl=30,ipv6=True,fakePath=folder+'/fake.db'),
                tun=dict(name='obhod-test',stack='system',table=2147483647,addresses=['172.19.0.1/30','fdfe:dcba:9876::1/126'],
                    routes=['0.0.0.0/0','::/0'],interfaces=['br-lan'],selective=True),
                nodes=[dict(id=n,type='socks5',server=host,port=port() if dead and n==node else p) for n,(host,p) in exits.items()],
                rules=[dict(id='route',domains=['test'],cidrs=[extra],target=node)])
        runner.write(config('a','','A'))
        stack.callback(runner.stop)
        stack.callback(gate.set)
        selector=['priority','9150','fwmark','0x4f4249','lookup','2147483647','protocol']
        def policy(op,proto):
            tun.ip('-4','rule',op,*selector,str(proto))
        def expect_busy():
            dump=tun.ip('-4','-details','rule')
            assert 'proto 77' in dump,dump
            p=subprocess.run([runner.binary,'run','-config',str(runner.file),'-state',str(runner.state),'-ipc',runner.ipc],
                capture_output=True,timeout=8)
            assert p.returncode==2 and json.loads(p.stdout)['error']['code']=='route_busy',p.stdout
            assert dump==tun.ip('-4','-details','rule'),'foreign policy modified'
        policy('add',77)
        expect_busy()
        policy('del',77)
        first=runner.start()
        initial=snap()
        index=socket.if_nametoindex('obhod-test')
        try:
            v4=client('dns','203.0.113.53','protected.test')
            assert v4.startswith('198.18.'),v4
            v6=client('dns','2001:db8::53','protected.test')
            assert v6.startswith('2001:2:'),v6
            assert client('tcpdns','203.0.113.53','protected.test')==v4
            assert client('tcp',v4,'A')=='A'
            assert client('tcp',v6,'A')=='A'
            assert client('tcp','198.51.100.77','A')=='A'
            assert client('stun','198.51.100.77')=='STUN before delayed DNS'
            client('other','198.51.100.77')
            client('other',v6)
            assert counts()['other']==1,counts()
            client('send','198.51.100.77','8888',guest)
            client('send','198.51.100.77','8888')
            assert counts()['control']==3,counts()
            # A router-originated stream remains pinned while the prefix leaves the set.
            sock,res,head=tun.request('A',True)
            next_cfg=config('b','a','B','203.0.113.0/24')
            applied=runner.call('apply',next_cfg)
            assert applied['pid']==first['pid'] and socket.if_nametoindex('obhod-test')==index
            assert client('tcp','203.0.113.77','B')=='B'
            assert client('tcp',v4,'B')=='B'
            assert client('tcp',v6,'B')=='B'
            assert client('dns','203.0.113.53','protected.test')==v4
            client('send','198.51.100.77','8888')
            assert counts()['control']==4,counts()
            gate.set()
            checksum=hashlib.sha256(head+res.read()).hexdigest()
            assert checksum==hashlib.sha256(DATA).hexdigest()
            res.close();sock.close()
            changed=snap()
            nft('delete table inet fw4')
            fw4()
            runner.call('reconcile')
            assert client('tcp',v4,'B')=='B'
            tun.ip('link','set','wan0','down')
            tun.ip('link','set','wan0','up')
            tun.ip('-6','addr','replace','fd00:12::1/64','dev','wan0','nodad')
            wan('ip','-6','addr','replace','fd00:12::2/64','dev','wan0p','nodad')
            tun.ip('route','replace','default','via','10.12.0.2','dev','wan0')
            tun.ip('-6','route','replace','default','via','fd00:12::2','dev','wan0')
            assert runner.call('reconcile')['pid']==first['pid']
            assert client('tcp',v4,'B')=='B'
            runner.call('apply',config('bad','b','B','203.0.113.0/24',True))
            assert client('dns','203.0.113.53','offline.test')=='rcode 2'
            assert client('dns','2001:db8::53','offline.test')=='rcode 2'
            runner.call('apply',config('restored','bad','B','203.0.113.0/24'))
            runner.process.kill();runner.process.wait()
            crash=snap()
            client('send','203.0.113.53','53')
            client('send','2001:db8::53','53')
            client('send',v4,'8888')
            assert counts()=={'dns4':0,'dns6':0,'control':4,'other':1},counts()
            # Substitute a foreign rule with *identical* selectors during
            # the outage. The old owner journal must not grant permission
            # to adopt or delete it. Restore only this lab's own fixture.
            policy('del',253)
            policy('add',77)
            expect_busy()
            policy('del',77)
            policy('add',253)
            restarted=runner.start()
            assert restarted['active']=='restored'
            assert client('tcp',v4,'B')=='B'
            assert client('dns','203.0.113.53','protected.test')==v4
            assert counts()=={'dns4':0,'dns6':0,'control':4,'other':1},counts()
            runner.stop()
            # IPv6 off still protects selected v6 literals and cached FakeIPs.
            # A pure UDP/443 rule must also match before any IP whitelist.
            v4only=config('ipv4','','A','2001:db8:88::/48')
            v4only['dns']['ipv6']=False
            v4only['tun'].update(routes=['0.0.0.0/0'],addresses=['172.19.0.1/30'])
            runner.state=runner.folder/'v4.state'
            runner.write(v4only)
            runner.start()
            assert client('dns','203.0.113.53','protected.test')==v4
            v4only.update(revision='noquic',base='ipv4')
            v4only['rules'].insert(0,dict(id='noquic',network='udp',ports=[443],target='block'))
            assert runner.call('apply',v4only)['active']=='noquic'
            for target,portnum in [('2001:db8::53',53),('2001:db8:88::1',8888),(v6,8888),
                                   ('203.0.113.55',443),('2001:db8::55',443)]:
                client('send',target,str(portnum))
            assert counts()=={'dns4':0,'dns6':0,'control':4,'other':1},counts()
            noquic=snap()
            runner.stop()
            after=snap()
            assert 'obhod_native' not in after['nft'] and 'owner_' not in after['nft']
            for key in before:
                if key!='nft':
                    assert sorted(before[key].splitlines())==sorted(after[key].splitlines()),(key,before[key],after[key])
            return dict(result='PASS',foreignRulePreserved=True,rejectedForeignRecovery=True,ifindex=index,first=first,applied=applied,events=events,sha256=checksum,
                        wan=counts(),before=before,running=initial,changed=changed,crash=crash,noquic=noquic,after=after)
        except Exception:
            print(snap(),events,file=sys.stderr)
            raise

if __name__=='__main__':
    if sys.argv[1]=='client':
        in_lan(*sys.argv[2:])
    else:
        report=lab(sys.argv[1])
        report["binary"]=hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
        print(json.dumps(report,indent=2))
