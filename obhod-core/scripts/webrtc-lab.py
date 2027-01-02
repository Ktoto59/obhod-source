#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Chromium ICE on a separate LAN behind the Linux System TUN. Run via unshare -n."""
import contextlib
import hashlib
import http.server
import importlib
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import tempfile
import threading

from accept import LO, Runner, port, serve
router = importlib.import_module("router-lab")
udp = importlib.import_module("udp-lifetime")
target = ("198.51.100.77", 3478)
mapping = {"A": "192.0.2.7", "B": "192.0.2.8"}

# Never request a microphone or camera. Record only server-reflexive ICE
# candidates, without host candidates, session descriptions or credentials.
page = b"""<!doctype html><meta charset="utf-8"><title>Local ICE test</title>
<pre role="status">gathering</pre>
<script>
(async () => {
  const candidates = [];
  const result = { candidates, version: navigator.userAgent.match(/(?:Headless)?Chrome\\/([0-9.]+)/)?.[1] };
  try {
    const pc = new RTCPeerConnection({iceServers:[{urls:'stun:198.51.100.77:3478'}]});
    pc.createDataChannel('ice');
    let finish;
    const done = new Promise(resolve => { finish = resolve; });
    pc.onicecandidate = ({candidate}) => {
      if (!candidate) return finish();
      if (candidate.type === 'srflx') {
        candidates.push([candidate.protocol, candidate.address, candidate.port]);
        finish();
      }
    };
    await pc.setLocalDescription(await pc.createOffer());
    await Promise.race([done, new Promise(resolve => setTimeout(resolve, 3500))]);
    result.gathering = pc.iceGatheringState;
    pc.close();
  } catch (e) { result.error = e.name; }
  const body = JSON.stringify(result);
  await fetch('/result', {method:'POST', body});
  const view = document.querySelector('pre');
  view.textContent = body;
  view.id = 'done';
})();
</script>"""


class Page(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self):
        assert self.path == "/result"
        n = int(self.headers["Content-Length"])
        assert 0 < n < 4096
        self.server.results.append(json.loads(self.rfile.read(n)))
        self.send_response(204)
        self.end_headers()


def browser(cli, browsers):
    assert os.getpid() == 1 and sorted(socket.if_nameindex(), key=lambda x:x[1])[0][1] == "br-lanp"
    user = pwd.getpwnam("nobody")
    with http.server.ThreadingHTTPServer((LO,0),Page) as srv, tempfile.TemporaryDirectory(dir="/tmp") as folder:
        srv.results = []
        thread = threading.Thread(target=srv.serve_forever,daemon=True)
        thread.start()
        try:
            dest = Path(folder)/"output/playwright"
            dest.mkdir(parents=True)
            for p in (dest, dest.parent, Path(folder)):
                os.chown(p, user.pw_uid, user.pw_gid)
            cmd = ["setpriv", "--reuid", str(user.pw_uid), "--regid", str(user.pw_gid), "--clear-groups",
                   "--no-new-privs", "node", cli, "screenshot", "--browser", "chromium", "--timeout", "7500",
                   "--wait-for-selector", "#done", "http://127.0.0.1:%d/" % srv.server_port, "output/playwright/ice.png"]
            subprocess.run(cmd,check=True,timeout=10,cwd=folder,stdout=subprocess.DEVNULL,
                           env=dict(PATH=os.environ["PATH"],PLAYWRIGHT_BROWSERS_PATH=browsers,
                                    HOME=folder,TMPDIR=folder,LANG="C.UTF-8"))
            assert len(srv.results)==1 and "error" not in srv.results[0],srv.results
            return srv.results[0]
        finally:
            srv.shutdown()
            thread.join()


class Stun(udp.Sink):
    def answer(self, dst, body):
        assert dst == target
        reply = udp.binding_reply(body,mapping[self.server.name])
        self.server.events.append(self.server.name)
        return reply


def run(binary, cli, browsers):
    router.tun.check_isolation()
    with contextlib.ExitStack() as stack:
        lan = router.peer(stack,"br-lan",11)
        router.peer(stack,"wan0",12)
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        router.tun.ip("route","add","default","via","10.12.0.2","dev","wan0")
        router.fw4()
        router.nft("""table inet ice_lab {
 chain input_lan { type filter hook prerouting priority -310; policy accept;
  iifname "br-lan" ip daddr 198.51.100.77 udp dport 3478 counter comment "lan"
 }
 chain output_wan { type filter hook postrouting priority 110; policy accept;
  oifname "wan0" udp dport 3478 counter comment "wan"
 }
}""")
        def counts():
            lines = router.command("nft","list","table","inet","ice_lab").splitlines()
            return {x.split('"')[-2]:int(x.split("counter packets ")[1].split()[0]) for x in lines if "counter packets " in x}
        lan(sys.executable,router.__file__,"client","send",target[0],str(target[1]))
        assert counts()=={"lan":1,"wan":1},counts()

        events,rows = [],[]
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        runner = Runner(binary,folder)
        sinks = {n:serve(stack,Stun,n,events,None) for n in "AB"}
        proxy_port = port()
        # Keep an unused port bound but not listening to simulate an unavailable node.
        dead = stack.enter_context(socket.socket())
        dead.bind((LO,0))
        resolver = dict(protocol="tls",server="198.51.101.53",serverName="resolver.lab",port=853)
        def config(rev,base,node):
            return dict(schema=1,revision=rev,base=base,mode="tun",listen=f"{LO}:{proxy_port}",final="direct",
                dns=dict(listen="127.0.0.1:1053",direct=[resolver],proxy=[resolver],ttl=30,fakePath=folder+"/fake.db"),
                tun=dict(name="obhod-test",stack="system",table=2147483647,addresses=["172.19.0.1/30"],
                         routes=["0.0.0.0/0"],interfaces=["br-lan"],selective=True),
                nodes=[dict(id=n,type="socks5",server=h,port=(dead.getsockname()[1] if rev=="offline" and n==node else p))
                       for n,(h,p) in sinks.items()],
                rules=[dict(id="ice",cidrs=["198.51.100.0/24"],target=node)])
        runner.write(config("a","","A"))
        stack.callback(runner.stop)
        first = runner.start()
        index = socket.if_nametoindex("obhod-test")
        previous = ""
        for generation,(rev,name) in enumerate([("a","A"),("b","B"),("offline","B"),("restored","B")],1):
            if previous:
                assert runner.call("apply",config(rev,previous,name))["result"]=="applied"
            start, n = counts(),len(events)
            info = json.loads(lan("unshare","-m","-p","-f","--mount-proc",sys.executable,__file__,"browser",cli,browsers))
            state = runner.call("status")
            assert state["active"]==rev and state["generation"]==generation
            assert state["pid"]==first["pid"] and state["started"]==first["started"]
            assert socket.if_nametoindex("obhod-test")==index
            end = counts()
            seen = events[n:]
            assert end["lan"]>start["lan"] and end["wan"]==1 and info["version"],(start,end,seen,info)
            if rev=="offline":
                assert not seen and not info["candidates"],(seen,info)
            else:
                assert set(seen)=={name} and info["candidates"]==[["udp",mapping[name],49000]],(seen,info)
            rows.append(dict(active=rev,generation=generation,requests=end["lan"]-start["lan"],exits=seen,
                             wan=end["wan"]-start["wan"],**info))
            previous = rev
        runner.stop()
        assert "obhod-test" not in dict(socket.if_nameindex()).values()
        return dict(result="PASS",binary=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                    pid=first["pid"],ifindex=index,started=first["started"],wanControl=1,rows=rows)


if __name__ == "__main__":
    if sys.argv[1]=="browser":
        print(json.dumps(browser(*sys.argv[2:])))
    else:
        print(json.dumps(run(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:])),indent=2))
