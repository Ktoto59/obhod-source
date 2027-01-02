#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bounded controller soak and low-memory refusal. No OS route changes."""
import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import platform
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from accept import DATA, LO, Direct, Exit, Runner, download, port, serve
from benchstats import percentiles, sample

class Gate(threading.Event):
    def __init__(self, rounds):
        super().__init__()
        self.timeout = max(180, rounds * .025)

    def wait(self,timeout=None):
        return super().wait(self.timeout)


@contextlib.contextmanager
def low_memory(pid, result):
    # The main lab process stays outside the limit. Only this new test peer
    # and the filler are ever placed in the disposable child cgroup.
    root=pathlib.Path("/sys/fs/cgroup")
    if pathlib.Path("/proc/self/cgroup").read_text().strip()!="0::/":
        raise RuntimeError("requires a test environment with a private cgroup v2 root")
    group=pathlib.Path(tempfile.mkdtemp(prefix="obhod-test-", dir=root))
    with contextlib.ExitStack() as stack:
        stack.callback(group.rmdir)
        (group/"memory.max").write_text(str(96 << 20))
        if (group/"memory.swap.max").exists():
            (group/"memory.swap.max").write_text("0")
        subprocess.run(["mount","--bind",str(group),str(root)],check=True)
        def restore():
            # Unmount first, then return the test child to its original group.
            subprocess.run(["umount",str(root)],check=True)
            if pid in (int(n) for n in (group/"cgroup.procs").read_text().split()):
                (root/"cgroup.procs").write_text(str(pid))
        stack.callback(restore)
        (root/"cgroup.procs").write_text(str(pid))
        filler = subprocess.Popen([sys.executable,"-c", """
import pathlib, os, sys
root=pathlib.Path('/sys/fs/cgroup')
(root/'cgroup.procs').write_text(str(os.getpid()))
limit=int((root/'memory.max').read_text())
blocks=[]
while int((root/'memory.current').read_text()) < limit - (11<<20):
    blocks.append(bytearray(1<<20))
print('ready',flush=True)
sys.stdin.read(1)
"""],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        stack.callback(filler.wait,timeout=5)
        stack.callback(filler.stdout.close)
        stack.callback(filler.stdin.close)
        assert filler.stdout.readline().strip()=="ready"
        result["limit"]=int((root/"memory.max").read_text())
        result["current"]=int((root/"memory.current").read_text())
        yield
        result["events"]=dict(s.split() for s in (root/"memory.events").read_text().splitlines())
        assert int(result["events"]["oom_kill"])==0


def open_pipe(runner):
    # The CRT maps ERROR_PIPE_BUSY to EINVAL. Preserve the real error and
    # use the same two-second connection budget as the Go client. No retry
    # after opening the channel, especially not after a write.
    import _winapi as win
    import msvcrt
    name = "\\\\.\\pipe\\" + runner.ipc
    deadline = time.monotonic() + 2
    while True:
        try:
            handle = win.CreateFile(name, win.GENERIC_READ | win.GENERIC_WRITE, 0, 0,
                                    win.OPEN_EXISTING, 0x100000, 0)  # SECURITY_SQOS_PRESENT, anonymous
            break
        except OSError as error:
            remaining = deadline - time.monotonic()
            if error.winerror != win.ERROR_PIPE_BUSY or remaining <= 0:
                raise
            runner.pipe_waits += 1
            win.WaitNamedPipe(name, max(1, int(remaining * 1000)))
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
    except BaseException:
        win.CloseHandle(handle)
        raise
    return os.fdopen(fd, "r+b", buffering=0)


def frame(runner, body):
    raw = json.dumps(body, separators=(",", ":")).encode()
    with contextlib.ExitStack() as stack:
        if os.name == "nt":
            stream = stack.enter_context(open_pipe(runner))
        else:
            sock = stack.enter_context(socket.socket(socket.AF_UNIX))
            sock.settimeout(20)
            sock.connect(runner.ipc)
            stream = stack.enter_context(sock.makefile("rwb", 0))
        msg = struct.pack("!I", len(raw))+raw
        assert stream.write(msg) == len(msg)
        def take(n):
            buf = bytearray()
            while len(buf)<n:
                piece = stream.read(n-len(buf))
                if not piece:
                    raise EOFError
                buf += piece
            return buf
        size = struct.unpack("!I", take(4))[0]
        assert 0 < size < 8*1024*1024
        return json.loads(take(size))


def main(args):
    if args.pressure:
        assert os.name=="posix" and os.getpid()==1, "require a fresh unshare -m -n -pf --mount-proc"
        subprocess.run(["ip","link","set","lo","up"], check=True)
        # Only alter the /proc view in this one private mount namespace.
        subprocess.run(["mount","--make-rprivate","/"], check=True)
    with contextlib.ExitStack() as stack:
        folder=pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        runner=Runner(args.binary,folder)
        runner.pipe_waits=0
        gate=Gate(args.rounds)
        events=[]
        target=serve(stack, Direct, "direct", events, gate)
        a=serve(stack, Exit, "A", events, gate)
        b=serve(stack, Exit, "B", events, gate)
        proxy=LO,port()
        def config(i):
            return dict(schema=1, revision=f"r{i}", base=f"r{i-1}" if i else "", listen="%s:%d"%proxy,
                        nodes=[dict(id=n,type="socks5",server=LO,port=p) for n,(_,p) in (("A",a),("B",b))],
                        final="block",rules=[dict(id="loop",cidrs=["127.0.0.1/32"],target="B" if i%2 else "A")])
        runner.write(config(0))
        stack.callback(runner.stop)
        stack.callback(gate.set)
        first=runner.start()
        sock,reply,start=download(proxy,target,"A",True)
        def status():
            v=frame(runner,dict(ipc=1,command="status",metrics=True))
            assert v["pid"]==first["pid"] and v["started"]==first["started"]
            record=dict(sample(runner.process),go=v["metrics"],old=v["oldFlows"],revision=v["active"],generation=v["generation"])
            if args.trace_threads and os.name=="nt" and (v["generation"]-1)%1000==0:
                # Query only this child and keep PowerShell out of the timed benchmark.
                record["threads"]=int(subprocess.check_output(
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                     f"(Get-Process -Id {runner.process.pid} -ErrorAction Stop).Threads.Count"],
                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=10))
            return record
        data={"platform":platform.platform(),"binary":hashlib.sha256(pathlib.Path(args.binary).read_bytes()).hexdigest(),
              "initial":status(),"samples":[]}
        if args.pressure:
            with low_memory(runner.process.pid,data):
                before=runner.state.stat().st_mtime_ns
                candidate=config(1)
                sites=folder/"large.json"
                sites.write_text(json.dumps(dict(version=3,rules=[dict(domain_suffix=[f"z{k}.test" for k in range(30000)])])))
                candidate["lists"]=[dict(id="domains",path=str(sites))]
                rejected=frame(runner,dict(ipc=1,command="apply",config=candidate))
                assert rejected.get("error",{}).get("code")=="resource_limit",rejected
                assert status()["revision"]=="r0" and before==runner.state.stat().st_mtime_ns
                download(proxy,target,"A")
                data["refused"]=rejected["error"]
        count=1 if args.pressure else args.rounds
        for i in range(1,count+1):
            c=config(i)
            r=frame(runner,dict(ipc=1,command="apply",config=c))
            assert r["result"]=="applied" and r["generation"]==i+1 and r["oldFlows"]>=1,r
            if i%50==0 or i==count:
                download(proxy,target,c["rules"][0]["target"])
                v=status()
                assert v["go"]["probeTimers"]==1 and v["go"]["oldGenerations"]==1
                data["samples"].append(v)
        gate.set()
        digest=hashlib.sha256(start+reply.read()).hexdigest()
        reply.close()
        sock.close()
        assert digest==hashlib.sha256(DATA).hexdigest()
        time.sleep(2)
        end=status()
        data.update(idle=end,sha256=digest,pipeWaits=runner.pipe_waits)
        if not args.pressure:
            field="handles" if os.name=="nt" else "fd"
            vals=[s[field] for s in data["samples"]]
            growth=statistics.median(vals[-4:])-statistics.median(vals[len(vals)//2-2:len(vals)//2+2])
            data.update(resources=percentiles(vals),growth=growth)
            assert growth <= (24 if os.name=="nt" else 3),data
        assert end["old"]==end["go"]["oldGenerations"]==end["go"]["heldOutbounds"]==0
        assert end["go"]["goroutines"]<=data["initial"]["go"]["goroutines"]+2
        return dict(data,result="PASS")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary")
    p.add_argument("--rounds",type=int,default=1000)
    p.add_argument("--pressure", action="store_true")
    p.add_argument("--trace-threads", action="store_true",
                   help="On Windows record child OS thread counts every 1000 applies outside the timed benchmark.")
    print(json.dumps(main(p.parse_args()),indent=2))
