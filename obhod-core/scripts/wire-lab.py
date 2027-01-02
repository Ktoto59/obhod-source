#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Interoperability with the separate Windows client source built as a Linux test peer.
Run with unshare -n on Linux. The namespace MUST contain only the loopback device.
"""
import argparse
import base64
import contextlib
import copy
import hashlib
import http.client
import importlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from accept import DATA, LO, Runner, associate, exact, port

lab = importlib.import_module("protocol-lab")
DEST = ("192.0.2.31", "2001:db8::31")
PARAMS = dict(jc=2,jmin=32,jmax=71,s1=12,s2=18,s3=4,s4=7,
              h1="101-104",h2="212",h3="300-301",h4="410",
              i1="<b 0x001122><r 8><t>",i2="<rc 10>",i3="<rd 10>",i4="<dz 2><r 16>",i5="<b 0x7890>")


def b64(b):
    return base64.b64encode(b).decode("ascii")


def pair():
    k = x25519.X25519PrivateKey.generate()
    return (b64(k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())),
            b64(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))


def setup(name, kind, listen):
    client, cp = pair()
    server, sp = pair()
    psk = b64(secrets.token_bytes(32))
    prefix = "1" if name == "A" else "2"
    addresses = [f"10.82.{prefix}.2/32", f"fd82:{prefix}::2/128"]
    peer = dict(public_key=cp, allowed_ips=addresses)
    node = dict(id="test",type=kind,server=LO,port=listen,wireguard=dict(
        privateKey=client,peerPublicKey=sp,preSharedKey=psk,mtu=1408,keepalive=25,networkFamily="dual",
        addresses=addresses,allowedIps=[DEST[0]+"/32",DEST[1]+"/128"]))
    remote = dict(tag=name,type=kind,listen_port=listen,private_key=server,peers=[peer],mtu=1408,
                  address=[f"10.82.{prefix}.1/32", f"fd82:{prefix}::1/128"])
    if kind=="awg":
        remote.update(useIntegratedTun=False,**PARAMS)
        node["wireguard"]["awg"]=dict(PARAMS)
        peer.update(preshared_key=psk)
    else:
        remote.update(system=False)
        peer.update(pre_shared_key=psk)
    return remote,node


def endpoint(dest):
    addr = ipaddress.ip_address(dest)
    return bytes([1 if addr.version==4 else 4])+addr.packed+(8080).to_bytes(2,'big')


def fetch(stack,proxy,dest,letter,slow=False):
    s=stack.enter_context(socket.create_connection(proxy,18))
    s.sendall(bytes([5,1,0]))
    assert exact(s,2)==bytes([5,0])
    s.sendall(bytes([5,1,0])+endpoint(dest))
    reply=exact(s,10)
    assert reply[1]==0,(letter,dest,"SOCKS rejected",reply[1])
    path="/slow" if slow else "/"
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n".encode())
    r=stack.enter_context(http.client.HTTPResponse(s))
    r.begin()
    assert r.getheader("X-Exit")==letter
    if slow:
        return r,r.read(65536)
    assert r.read()==letter.encode()


def packets(conn,dest,letter):
    frame=bytes(3)+endpoint(dest)
    conn.settimeout(8)
    conn.send(frame+b"udp")
    assert conn.recv(1600)==frame+letter.encode()+b"udp"


def check(exe,reference,kind,emulator,reapply=False):
    with contextlib.ExitStack() as stack:
        tmp=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        servers,links,routes,seen=[],{},[],[]
        gate=threading.Event()
        stack.callback(gate.set)
        for name in ("A","B"):
            p=port()
            while p in [s["listen_port"] for s in servers]:
                p=port()
            remote,links[name]=setup(name,kind,p)
            servers.append(remote)
            for network in ("tcp","udp"):
                listener=lab.sink(stack,network,name,seen,gate)
                routes.append(dict(inbound=[name],network=network,action="route",outbound="sink",
                                   override_address=LO,override_port=listener))
        sentinel=port()
        peer_file=tmp/"peer.json"
        peer_file.write_text(json.dumps(dict(log=dict(level="error"),endpoints=servers,
                            inbounds=[dict(type="http",listen=LO,listen_port=sentinel,tag="ready")],
                            dns=dict(servers=[dict(type="udp",tag="local",server=LO)]),
                            outbounds=[dict(type="direct",tag="sink")], route=dict(rules=routes))))
        log=stack.enter_context((tmp/"peer.log").open("wb"))
        peer=stack.enter_context(subprocess.Popen([reference,"run","-c",str(peer_file)],stdout=log,stderr=log))
        stack.callback(peer.terminate)
        for _ in range(200):
            if peer.poll() is not None:
                # No private material, environment, or configuration in diagnostics.
                reason=(tmp/"peer.log").read_text(errors="ignore")
                reasons=("unknown field","missing","invalid","unsupported","permission denied",
                         "already in use","not included","not available","bad key","parse")
                raise RuntimeError("reference startup failed",kind,[s for s in reasons if s in reason])
            try:
                with socket.create_connection((LO,sentinel),0.1):
                    break
            except OSError:
                time.sleep(.03)
        else:
            raise TimeoutError("reference not ready")
        proxy=(LO,port())
        def cfg(rev,base,node):
            return dict(schema=1,revision=rev,base=base,listen="%s:%d"%proxy,mode="local-proxy",final="block",
                        nodes=[node],rules=[dict(id="route",target="test",cidrs=[DEST[0]+"/32",DEST[1]+"/128"])])
        runner=Runner(exe,tmp,emulator)
        runner.write(cfg("a","",links["A"]))
        stack.callback(runner.stop)
        origin=runner.start()
        # Only the namespace-local WireGuard peer can reach the receivers.
        slow,head=fetch(stack,proxy,DEST[0],"A",True)
        assert len(head)==65536
        fetch(stack,proxy,DEST[1],"A")
        first=associate(stack,proxy)
        for dest in DEST:
            packets(first,dest,"A")
        base="a"
        cycles=4 if reapply else 0
        for i in range(1,cycles+1):
            rev=f"rules-{i}"
            rules=cfg(rev,base,links["A"])
            rules["rules"].append(dict(id="guard",target="block",cidrs=[f"192.0.2.{i}/32"]))
            reply=runner.call("apply",rules)
            assert reply["result"]=="applied" and reply["active"]==rev
            assert reply["generation"]==i+1 and reply["oldFlows"]>=3
            assert reply["pid"]==origin["pid"] and reply["started"]==origin["started"]
            base=rev
            fetch(stack,proxy,DEST[i%2],"A")
            for dest in DEST:
                packets(first,dest,"A")
            same=runner.call("apply",dict(rules,revision=f"same-{i}",base=rev))
            assert same["result"]=="noop" and same["active"]==rev and same["generation"]==i+1
        rotated=copy.deepcopy(links["A"])
        rotated["wireguard"]["preSharedKey"]=b64(secrets.token_bytes(32))
        pending=runner.call("apply",cfg("pending",base,rotated),code=5)
        assert pending["result"]=="restart_required" and pending["active"]==base and pending["pending"]=="pending"
        fetch(stack,proxy,DEST[0],"A")
        changed=runner.call("apply",cfg("b","pending",links["B"]))
        assert changed["result"]=="applied" and changed["generation"]==cycles+2 and changed["oldFlows"]>=3
        assert changed["pid"]==origin["pid"] and changed["started"]==origin["started"]
        second=associate(stack,proxy)
        for dest in DEST:
            fetch(stack,proxy,dest,"B")
            packets(first,dest,"A")
            packets(second,dest,"B")
        gate.set()
        digest=hashlib.sha256(head+slow.read()).hexdigest()
        assert digest==hashlib.sha256(DATA).hexdigest()
        assert [s for s in seen if s.endswith("-tcp")]==["A-tcp"]*(3+cycles)+["B-tcp"]*2
        assert [s for s in seen if s.endswith("-udp")]==["A-udp"]*(3+2*cycles)+["B-udp","A-udp","B-udp"]
        assert peer.poll() is None
        runner.stop()
        return dict(name=kind,result="PASS",events=seen,sha256=digest,oldFlows=changed["oldFlows"],
                    pid=origin["pid"],started=origin["started"],generation=changed["generation"],
                    samePeer=pending["result"],ruleChanges=cycles,noop=cycles,
                    rotatedPeer=changed["result"],tcp=["ipv4","ipv6"],udp=["ipv4","ipv6"])


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe",type=Path)
    cli.add_argument("reference",type=Path)
    cli.add_argument("--emulator")
    cli.add_argument("--only",choices=["wireguard","awg"])
    cli.add_argument("--reapply",action="store_true",help="hold both IP families through four edits and noops")
    args=cli.parse_args()
    if not __debug__ or os.path.samefile("/proc/self/ns/net","/proc/1/ns/net") or socket.if_nameindex()!=[(1,"lo")]:
        raise SystemExit("Run in a new, empty network namespace with unshare -n")
    os.umask(0o077)
    subprocess.run(["ip","link","set","lo","up"],check=True)
    report=dict(binary=hashlib.sha256(args.exe.read_bytes()).hexdigest(),
                reference=hashlib.sha256(args.reference.read_bytes()).hexdigest(),
                emulator=args.emulator,cases=[])
    for kind in ([args.only] if args.only else ["wireguard","awg"]):
        report["cases"].append(check(args.exe,args.reference,kind,args.emulator,args.reapply))
    report["result"]="PASS"
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
