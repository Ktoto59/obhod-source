#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Black box protocol interop. The reference process is the remote peer only.

The standalone mode uses IPv4 loopback. In a disposable guest only the reference
servers use the private TAP. The sink ports are never passed to Native.
"""
import argparse
import base64
import contextlib
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import secrets
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from accept import DATA, LO, Runner, associate, download, endpoint, exact, exchange, port, send_http


def certificate(folder):
    pem, key = str(folder/"cert.pem"), str(folder/"key.pem")
    if shutil.which("openssl"):
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-x509", "-nodes", "-days", "1",
                        "-subj", "/CN=peer.test", "-addext", "subjectAltName=DNS:peer.test",
                        "-keyout", key, "-out", pem], stderr=subprocess.DEVNULL, check=True)
    else:
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        owner = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "peer.test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(owner).issuer_name(owner).public_key(private.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("peer.test")]), critical=False)
                .sign(private, hashes.SHA256()))
        Path(key).write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
        Path(pem).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return {"enabled": True, "certificate_path": pem, "key_path": key}


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.events.append(self.server.label + "-tcp")
        if self.server.release_on_b and self.server.label == "B":
            self.server.gate.set()
        self.request.settimeout(16)
        send_http(self.request, self.server.label, self.server.gate)


class Packets(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.events.append(self.server.label + "-udp")
        sock.sendto(self.server.label.encode()+data, self.client_address)


def sink(stack, kind, name, events, gate, release_on_b=False):
    server = socketserver.ThreadingTCPServer if kind == "tcp" else socketserver.ThreadingUDPServer
    handler = Target if kind == "tcp" else Packets
    obj = stack.enter_context(server((LO, 0), handler))
    obj.daemon_threads = True
    obj.events, obj.gate, obj.label = events, gate, name
    obj.release_on_b = release_on_b
    threading.Thread(target=obj.serve_forever, args=(0.02,), daemon=True).start()
    stack.callback(obj.shutdown)
    return obj.server_address[1]


class CountSessions(socketserver.BaseRequestHandler):
    """Observe connections on just one side of a TLS pool without decrypting."""
    def handle(self):
        self.server.accepted.append(self.client_address[1])
        try:
            with socket.create_connection((LO, self.server.port), 8) as remote:
                while True:
                    ready, _, _ = select.select([remote, self.request], [], [], 15)
                    if not ready:
                        return
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            return
                        (remote if source is self.request else self.request).sendall(data)
        except OSError:
            pass


def cases(cap, tls_variants=False):
    if tls_variants:
        if not cap["utls"]:
            raise ValueError("with_utls required")
        for fp in ("chrome","firefox","ios","safari","edge","android","360","qq"):
            for flow in ("", "xtls-rprx-vision"):
                name = "vless-" + ("vision-" if flow else "") + fp
                yield name, "vless", dict(tls=True, fingerprint=fp, flow=flow)
        return
    yield "socks5-auth", "socks5", {}
    yield "http-auth", "http", {}
    yield "https-auth", "http", {"tls": True}
    for method in cap["shadowsocksMethods"]:
        yield "ss-"+method, "shadowsocks", {"method": method}
    for protocol in ["trojan", "vless"]:
        yield protocol+"-tcp", protocol, {}
        yield protocol+"-tls", protocol, {"tls": True}
        if cap["utls"]:
            yield protocol+"-utls", protocol, {"tls": True, "fingerprint": "chrome"}
        for transport in ["ws", "http", "grpc"]:
            if transport not in cap.get("transports", []):
                continue
            for mode in ("clear", "tls", "utls"):
                if mode=="utls" and not cap["utls"]:
                    continue
                opt = dict(transport=transport, tls=mode!="clear")
                if mode=="utls":
                    opt["fingerprint"]="chrome"
                yield protocol+"-"+transport+"-"+mode, protocol, opt
    yield "vless-vision", "vless", {"tls": True, "flow": "xtls-rprx-vision"}
    if "anytls" in cap["outbounds"]:
        yield "anytls", "anytls", {"tls": True}
        if cap["utls"]:
            yield "anytls-utls", "anytls", {"tls": True, "fingerprint": "chrome"}
    if cap.get("quic"):
        yield "hysteria2","hysteria2",{"tls":True}
        yield "hysteria2-salamander","hysteria2",{"tls":True,"obfs":True}
        for congestion in ("cubic","new_reno","bbr"):
            for relay in ("native","quic"):
                for early in (True,False):
                    name = f"tuic-{congestion}-{relay}" + ("-early" if early else "")
                    yield name, "tuic", dict(tls=True,congestion=congestion,relay=relay,early=early)


def peer(label, proto, opts, tls, listen):
    token = secrets.token_hex(18)
    node = dict(id="test", type=proto, server=LO, port=listen)
    server = dict(tag=label, type="socks" if proto == "socks5" else proto, listen=LO, listen_port=listen)
    if opts.get("tls"):
        node["tls"] = dict(serverName="peer.test", insecure=True)
        if "fingerprint" in opts:
            node["tls"]["fingerprint"] = opts["fingerprint"]
        server["tls"] = dict(tls)
    if "transport" in opts:
        kind = opts["transport"]
        if kind == "grpc":
            node["transport"] = dict(type=kind, path="LabTunnel")
            server["transport"] = dict(type=kind, service_name="LabTunnel")
        else:
            node["transport"] = dict(type=kind, path="/lab/route", host="tunnel.test")
            server["transport"] = dict(type=kind, path="/lab/route")
            if kind == "ws":
                server["transport"]["headers"] = {"Host":"tunnel.test"}
            else:
                server["transport"]["host"] = ["tunnel.test"]
    if proto in ("http", "socks5"):
        node.update(username="local", password=token)
        server["users"] = [dict(username="local", password=token)]
    elif proto == "shadowsocks":
        method = opts["method"]
        if "2022" in method:
            token = base64.b64encode(secrets.token_bytes(16 if "128" in method else 32)).decode()
        node.update(method=method, password=token)
        server.update(method=method, password=token)
    elif proto == "vless":
        node.update(uuid=str(uuid.uuid4()), flow=opts.get("flow", ""))
        server["users"] = [dict(name="client", uuid=node["uuid"], flow=node["flow"])]
    elif proto in ("tuic","hysteria2"):
        node.update(password=token)
        server["tls"]["alpn"]=["h3"]
        user = dict(name="client",password=token)
        if proto == "tuic":
            user["uuid"] = node["uuid"] = str(uuid.uuid4())
            server.update(zero_rtt_handshake=opts["early"],congestion_control=opts["congestion"])
            node["tuic"]=dict(zeroRttHandshake=opts["early"],congestionControl=opts["congestion"],udpRelayMode=opts["relay"])
        elif opts.get("obfs"):
            password = secrets.token_hex(15)
            node["hysteria2"]=dict(upMbps=50,downMbps=100,obfsType="salamander",obfsPassword=password)
            server["obfs"]=dict(type="salamander",password=password)
        server["users"]=[user]
    elif proto in ("trojan", "anytls"):
        node.update(password=token)
        server["users"] = [dict(name="client", password=token)]
        if proto == "anytls":
            node["anytls"] = dict(idleSessionCheckInterval="5s", idleSessionTimeout="10s", minIdleSession=1)
    else:
        raise ValueError(proto)
    return server, node


def wrong(node):
    bad = copy.deepcopy(node)
    if "password" not in node:
        bad["uuid"] = str(uuid.uuid4())
    elif "2022" in node.get("method", ""):
        bad["password"] = base64.b64encode(secrets.token_bytes(len(base64.b64decode(node["password"])))).decode()
    else:
        bad["password"] = "redact-me"
    return bad


def refused(proxy, dest):
    with socket.create_connection(proxy, 4) as s:
        s.sendall(b"\5\1\0")
        assert exact(s, 2) == b"\5\0"
        s.sendall(b"\5\1\0" + endpoint(dest))
        if exact(s, 10)[1] != 0:
            return "denied"
        s.settimeout(0.65)
        try:
            s.sendall(b"GET / HTTP/1.1\r\nHost: peer.test\r\nConnection: close\r\n\r\n")
            assert not s.recv(32), "bad credentials reached a target"
        except socket.timeout:
            return "timeout"
        except (ConnectionError, EOFError):
            pass
        return "closed"


def guest_cases(vm, chosen, nodes, seen, gate, report, failed):
    for ix,(tag,typ,_) in enumerate(chosen):
        print("guest",tag,file=sys.stderr,flush=True)
        gate.clear()
        marker = len(seen)
        result = dict(name=tag,status="FAIL")
        try:
            b=nodes["B",tag]
            udp=typ!="http"
            answer=vm.call("protocol",dict(first=nodes["A",tag],second=b,wrong=wrong(b),udp=udp,watch=ix==0))
            result.update(answer)
            assert answer["sha256"]==hashlib.sha256(DATA).hexdigest()
            assert answer["oldFlows"]>=1 and answer["generation"]==4 and answer["invalidAuth"]
            assert answer["udp"]==udp and answer["watch"]==(ix==0)
            observed=seen[marker:]
            assert [e for e in observed if e.endswith("-tcp")]==["A-tcp","B-tcp","B-tcp"]
            assert [e for e in observed if e.endswith("-udp")]==(["A-udp","A-udp","B-udp"] if udp else [])
            result["status"]="PASS"
        except (RuntimeError,AssertionError) as exc:
            failed.append(tag)
            result["error"]=str(exc) if isinstance(exc,RuntimeError) else "observation mismatch"
            print(tag,result["error"],file=sys.stderr,flush=True)
        finally:
            gate.set()
            result["events"]=seen[marker:]
            report["cases"].append(result)
    report.update(status="FAIL" if failed else "PASS",arch=vm.arch,version=vm.version,
                  kernelSHA=hashlib.sha256(vm.kernel.read_bytes()).hexdigest(),packages=vm.digests,
                  ramMiB=vm.args.ram,boots=vm.boots)
    return report


def run(binary, reference, include, failed, emulator=None, vm=None, tls_variants=False, repeat=1):
    if not __debug__:
        raise RuntimeError("assertions required")
    if not 1<=repeat<=200 or vm and repeat!=1:
        raise ValueError("invalid repeat count")
    cap = vm.call("capabilities") if vm else json.loads(subprocess.check_output(([emulator] if emulator else []) + [binary, "capabilities"]))
    address = "10.11.0.2" if vm else LO
    out = dict(platform=platform.platform(), native=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
               peer=subprocess.check_output([reference, "version"], text=True).splitlines()[0],
               serverSha256=hashlib.sha256(Path(reference).read_bytes()).hexdigest(), cases=[])
    if emulator:
        out["emulator"] = subprocess.check_output([emulator,"--version"],text=True).splitlines()[0]
        out["arch"] = cap["arch"]
    chosen = [(tag, typ, opts) for tag, typ, opts in cases(cap,tls_variants) if not include or tag in include]
    if not chosen or (include and set(include)-{s[0] for s in chosen}):
        raise ValueError("case absent in this build")
    with contextlib.ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        runner = Runner(binary, folder, emulator)
        tls = certificate(folder)
        seen, gate = [], threading.Event()
        reserved=stack.enter_context(contextlib.ExitStack())
        def reserve():
            last_error = None
            for attempt in range(64):
                # An ephemeral TCP port need not be available to UDP on
                # Windows. Let each allocator pick candidates in turn.
                first, second = socket.SOCK_STREAM, socket.SOCK_DGRAM
                if sys.platform == "win32" and attempt % 2 == 0:
                    first, second = second, first
                # Keep the first port even on a conflict so we don't pick
                # the same rejected number on the next attempt.
                owner = reserved.enter_context(socket.socket(socket.AF_INET, first))
                other = socket.socket(socket.AF_INET, second)
                try:
                    owner.bind((address, 0))
                    other.bind(owner.getsockname())
                except OSError as exc:
                    last_error = exc
                    other.close()
                    continue
                reserved.enter_context(other)
                return owner.getsockname()[1]
            raise OSError("no local TCP/UDP port for test peer") from last_error
        proxy = (LO, reserve())
        held = stack.enter_context(socket.socket())
        held.bind((LO, 0))
        dest = held.getsockname()  # not listening, never the sink
        servers, routes, nodes, sessions = [], [], {}, {}
        for label in ("A", "B"):
            tags = []
            for tag, typ, opts in chosen:
                p = reserve()
                name = label+"-"+tag
                tags.append(name)
                remote, node = peer(name, typ, opts, tls, p)
                remote["listen"]=node["server"]=address
                if not vm and typ == "anytls" and label == "B":
                    counter = stack.enter_context(socketserver.ThreadingTCPServer((LO, 0), CountSessions))
                    counter.daemon_threads = True
                    counter.accepted, counter.port = [], p
                    threading.Thread(target=counter.serve_forever, args=(.02,), daemon=True).start()
                    stack.callback(counter.shutdown)
                    sessions[tag] = counter.accepted
                    node["port"] = counter.server_address[1]
                servers.append(remote)
                nodes[label, tag] = node
            for net in ("tcp", "udp"):
                target_port = sink(stack, net, label, seen, gate, release_on_b=bool(vm))
                routes.append(dict(inbound=tags, network=net, action="route", outbound="sink",
                                   override_address=LO, override_port=target_port))
        # The very first listener can be ready even if the process later fails
        # to bind one of the other 97 ports. Probe a final TCP sentinel.
        sentinel=reserve()
        servers.append(dict(tag="ready",type="http",listen=address,listen_port=sentinel,
                            users=[dict(username="check",password=secrets.token_hex(12))]))
        file = folder/"peer.json"
        file.write_text(json.dumps(dict(log=dict(level="error", timestamp=False), inbounds=servers,
                                       outbounds=[dict(type="direct", tag="sink")], route=dict(rules=routes))))
        def close(proc):
            if proc.poll() is None:
                proc.terminate()
                proc.wait(5)
        peer_log = stack.enter_context((folder/"peer.log").open("w+b"))
        reserved.close()
        proc = subprocess.Popen([reference, "run", "-c", str(file)], stdout=peer_log, stderr=peer_log)
        stack.callback(close, proc)
        for _ in range(100):
            if proc.poll() is not None:
                # Only print errors with the ephemeral credentials removed.
                message = (folder/"peer.log").read_text(errors="replace")
                problems = ("address already in use","bind","unsupported","unknown field","certificate","permission denied")
                raise RuntimeError("reference startup failed", [word for word in problems if word in message])
            try:
                with socket.create_connection((address, sentinel), .15):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("peer startup")

        if vm:
            return guest_cases(vm,chosen,nodes,seen,gate,out,failed)

        def doc(rev, base, node):
            return dict(schema=1, revision=rev, base=base, listen="%s:%s" % proxy, final="block",
                        nodes=[node], rules=[dict(id="test", cidrs=[LO+"/32"], target=node["id"])])
        runner.write(doc("initial", "", nodes["A", chosen[0][0]]))
        stack.callback(runner.stop)
        stack.callback(gate.set)
        first = runner.start()
        current = first["active"]
        def apply(node,allow_same=False):
            nonlocal current
            rev = uuid.uuid4().hex
            answer = runner.call("apply", doc(rev, current, node))
            assert answer["pid"] == first["pid"] and answer["started"] == first["started"]
            if allow_same and answer["result"]=="noop":
                assert answer["active"]==current
                return answer
            assert answer["active"] == rev, answer
            current = rev
            return answer
        for i, (tag, typ, opts) in enumerate(chosen*repeat):
            print("test", tag, file=sys.stderr, flush=True)
            gate.clear()
            marker = len(seen)
            a, b = nodes["A", tag], nodes["B", tag]
            result = dict(name=tag, status="FAIL")
            if repeat>1:
                result["trial"]=i//len(chosen)+1
            log_start = (folder/"peer.log").stat().st_size
            opens = len(sessions.get(tag,[]))
            try:
                if i:
                    apply(a,allow_same=repeat>1)
                with contextlib.ExitStack() as local:
                    sock, response, head = download(proxy, dest, "A", slow=True)
                    local.callback(sock.close)
                    local.callback(response.close)
                    if typ != "http":
                        assoc = associate(local, proxy)
                        exchange(assoc, dest, "A")
                    updated = apply(b)
                    assert updated["oldFlows"] >= 1
                    download(proxy, dest, "B")
                    if tag in sessions:
                        time.sleep(.1)
                        download(proxy, dest, "B")
                        assert len(sessions[tag]) == opens + 1, "idle connection was not reused"
                    if typ != "http":
                        exchange(assoc, dest, "A")
                        exchange(associate(local, proxy), dest, "B")
                    gate.set()
                    checksum = hashlib.sha256(head + response.read()).hexdigest()
                    assert checksum == hashlib.sha256(DATA).hexdigest()
                if typ in ("anytls", "tuic", "hysteria2"):
                    download(proxy, dest, "B")
                count = len(seen)
                previous = len(sessions.get(tag, []))
                apply(wrong(b))
                failure = refused(proxy, dest)
                assert len(seen) == count, seen[marker:]
                if tag in sessions:
                    assert len(sessions[tag]) == previous + 1, "stale TLS session reused with invalid credentials"
                    result["reusedIdle"] = True
                    result["replacedOnRotation"] = True
                apply(b)
                download(proxy, dest, "B")
                assert seen[marker] == "A-tcp" and seen[-1] == "B-tcp"
                if typ != "http":
                    assert seen[marker:].count("A-udp")==2 and seen[marker:].count("B-udp")==1
                result.update(status="PASS", sha256=checksum, oldFlows=updated["oldFlows"], invalidAuth=failure)
            except Exception as exc:
                failed.append(tag)
                result.update(error=type(exc).__name__)
                with (folder/"peer.log").open("rb") as reader:
                    reader.seek(log_start)
                    info=reader.read(32768).lower()
                    result["peerCategories"]=[s for s in (
                        "invalid","authentication","fallback","handshake","bad request","bad request size","timeout",
                        "unknown","reset","closed","eof","bind","context canceled","refused")
                        if s.encode() in info]
                import traceback
                # HTTP parse errors can contain frame headers or client IDs.
                # Keep only frame locations and the exception class.
                print(type(exc).__name__, [(Path(t.filename).name,t.name,t.lineno)
                      for t in traceback.extract_tb(exc.__traceback__)],file=sys.stderr,flush=True)
                if runner.process.poll() is not None:
                    from accept import process_exit
                    raise process_exit(runner.process) from exc
                if proc.poll() is not None:
                    raise RuntimeError("reference server exited during test") from exc
            finally:
                gate.set()
                result["events"] = seen[marker:]
                out["cases"].append(result)
        out["final"] = runner.call("status", args=["-metrics"])
        runner.stop()
        stderr = runner.process.stderr.read()
        if b"DATA RACE" in stderr:
            raise AssertionError("race detected")
        out["status"] = "FAIL" if failed else "PASS"
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("reference")
    parser.add_argument("include", nargs="*")
    parser.add_argument("--emulator")
    parser.add_argument("--tls-variants", action="store_true",help="test VLESS with the eight supported uTLS fingerprints, with and without Vision")
    parser.add_argument("--repeat",type=int,default=1,help="repeat the selected exchanges in the same process")
    errors = []
    print(json.dumps(run(**vars(parser.parse_args()), failed=errors), indent=2))
    sys.exit(1 if errors else 0)
