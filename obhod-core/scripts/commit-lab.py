#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Crash barriers via go build -overlay, followed by recovery on the normal executable."""
import argparse
import contextlib
import hashlib
import importlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import tempfile
import threading
import time
import traceback

from accept import DATA, LO, Exit, Runner, download, port, serve, socks

dns = importlib.import_module("dns-lab")
CORE = Path(__file__).resolve().parents[1]

# Each location must match once. These changes exist only in the temporary
# compiler overlay. Never introduce an environment-triggered pause into the
# shipped code. The parent kills only the subprocess it just launched.
BARRIERS = {
    "core/engine.go": [
        ("next, plan, err := prepareRetained(c, prev, e.direct, retained)",
         'labPause("prepare"); next, plan, err := prepareRetained(c, prev, e.direct, retained)'),
        ('checking.cancelUnless(next)', 'labPause("published"); checking.cancelUnless(next)'),
        ('e.pending = pending.Revision', 'labPause("recoverPending"); e.pending = pending.Revision')],
    "persist/state.go": [
        ('if _, err = tmp.Write(data); err == nil {', 'labPause("created"); if _, err = tmp.Write(data); err == nil {'),
        ('err = tmp.Sync()', 'labPause("written"); err = tmp.Sync()'),
        ('return replace(tmp.Name(), name)',
         'labPause("synced"); err = replace(tmp.Name(), name); if err == nil { labPause("renamed") }; return err')],
    "control/server.go": [
        ('reply := s.dispatch(q)', 'reply := s.dispatch(q); if q.Command=="apply" { labPause("receipt") }')],
    "resolver/fake.go": [
        ('id = uint32(seq)', 'id = uint32(seq); labPause("sequence")'),
        ('return b.Put([]byte(name), k[1:])',
         'labPause("reverse"); err = b.Put([]byte(name), k[1:]); labPause("forward"); return err'),
        ('return address(id, v6), nil', 'labPause("assigned"); return address(id, v6), nil')],
}

PAUSE = """
func labPause(stage string) {
    if stage != os.Getenv("OBHOD_LAB_BARRIER") { return }
    if err := os.WriteFile(os.Getenv("OBHOD_LAB_READY"), []byte(stage), 0600); err != nil { panic(err) }
    time.Sleep(30*time.Second)
    os.Exit(98)
}
"""


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(args, *, barriers=BARRIERS, pause=PAUSE):
    with tempfile.TemporaryDirectory() as tmp:
        replace, original = {}, {}
        for name, pairs in barriers.items():
            path = CORE/"internal"/name
            src = path.read_text()
            for key, value in pairs:
                if src.count(key) != 1:
                    raise ValueError(f"review fault barrier at {path.name}: {key}")
                src = src.replace(key, value)
            for pkg in ("os", "time"):
                if f'"{pkg}"' not in src:
                    src = src.replace("import (", f'import (\n\t"{pkg}"', 1)
            dest = Path(tmp)/path.name
            dest.write_text(src+pause)
            replace[str(path)] = str(dest)
            original[name] = sha(path)
        overlay = Path(tmp)/"overlay.json"
        overlay.write_text(json.dumps({"Replace": replace}))
        out = args.output.resolve()
        subprocess.run(["go", "build", "-mod=readonly", "-buildvcs=false", "-overlay", overlay,
                        "-trimpath", "-tags", args.tags, "-o", out, "./cmd/obhod-core"], cwd=CORE, check=True,
                       env=dict(os.environ, CGO_ENABLED="0", GOOS=args.target, GOARCH="amd64"))
        print(json.dumps(dict(binary=sha(out), original=original, target=args.target, tags=args.tags)))


def ensure_killed(process):
    if process.poll() is None:
        process.kill()
        process.wait(timeout=5)


def launch(binary, folder, stage, stack, startup=False, confirm=False):
    r = Runner(binary, folder)
    mark = folder / "barrier"
    mark.unlink(missing_ok=True)
    r.process = subprocess.Popen([*r.command, "run", "-ipc", r.ipc, "-config", r.file, "-state", r.state,
                                  *(["-confirm-pending"] if confirm else [])],
                                 env=dict(os.environ, OBHOD_LAB_BARRIER=stage, OBHOD_LAB_READY=str(mark)),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stack.callback(ensure_killed, r.process)
    if not startup:
        assert json.loads(r.process.stdout.readline())["result"] == "running"
    return r


def await_barrier(r, stage):
    deadline = time.monotonic()+12
    mark = r.folder / "barrier"
    while not mark.exists() or mark.stat().st_size != len(stage):
        if r.process.poll() is not None or time.monotonic() >= deadline:
            raise AssertionError((stage, "missing point", r.process.poll()))
        time.sleep(.005)
    assert mark.read_text() == stage


def interrupt(r, stage, case):
    await_barrier(r, stage)
    r.process.kill()
    exitcode = r.process.wait(timeout=6)
    assert exitcode == (-9 if os.name == "posix" else 1)
    stale = list(r.folder.glob(".obhod-commit-*"))
    case.update(pid=r.process.pid, exit=exitcode, stage=stage, orphanFiles=len(stale),
                orphanBytes=sum(x.stat().st_size for x in stale))


def exercise(args, stack, exits, case, stage, mode):
    work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    listeners = [port()]
    while len(listeners) < 2:
        next_port = port()
        if next_port not in listeners:
            listeners.append(next_port)
    nodes = [dict(id=n, type="socks5", server=LO, port=p) for n, (_, p) in zip("AB", exits)]

    def settings(which):
        lists = []
        for i in (1, 2):
            domains = [f"x{j:05d}-{i}.synthetic.test" for j in range(4000)]
            target = f"127.0.0.{10+which*10+i}/32"
            path = work/f"sites{i}.json"
            path.write_text(json.dumps(dict(version=3, rules=[dict(ip_cidr=[target]), dict(domain_suffix=domains)])))
            lists.append(dict(id=f"l{i}", path=str(path), sha256=sha(path), format="source"))
        p = listeners[which if mode == "confirm" else 0]
        return dict(schema=1, revision="ab"[which], base="a" if which else "", listen=f"{LO}:{p}",
                    nodes=nodes, lists=lists, final="block", rules=[dict(id="set", lists=["l1", "l2"],
                    target="AB"[which])])

    initial = Runner(args.binary, work)
    stack.callback(initial.stop)
    initial.write(settings(0))
    initial.start()
    second = settings(1)
    if mode == "confirm":
        assert initial.call("apply", second, code=5)["pending"] == "b"
    initial.stop()
    if mode == "apply":
        runner = launch(args.instrumented, work, stage, stack)
        cli = subprocess.Popen([*runner.command, "apply", "-ipc", runner.ipc],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stack.callback(ensure_killed, cli)
        cli.stdin.write(json.dumps(second).encode())
        cli.stdin.close()
        interrupt(runner, stage, case)
        assert cli.wait(timeout=8) == 4 and json.loads(cli.stdout.read())["error"]["code"] == "unavailable"
    elif mode == "confirm":
        spontaneous = stage == "recoverPending"
        runner = launch(args.instrumented, work, stage, stack, startup=True, confirm=not spontaneous)
        interrupt(runner, stage, case)
    else:
        assert stage == "acked"
        initial.start()
        assert initial.call("apply", second)["active"] == "b"
        initial.process.kill()
        case.update(stage=stage, pid=initial.process.pid, exit=initial.process.wait(timeout=6))
    for path in work.glob("sites*.json"):
        path.unlink()
    updated = stage in {"renamed", "published", "receipt", "acked"}
    pending = not updated and mode == "confirm"
    active = "b" if updated else "a"

    def verify(index, waiting, confirm=False):
        r = Runner(args.binary, work)
        stack.callback(r.stop)
        info = r.start(*(["-confirm-pending"] if confirm else []))
        assert info["active"] == "ab"[index] and info.get("pending", "") == ("b" if waiting else "")
        local = LO, listeners[index if mode == "confirm" else 0]
        for k in (1, 2):
            download(local, (f"127.0.0.{10+index*10+k}", 8443), "AB"[index])
            socks(local, (f"127.0.0.{20-index*10+k}", 8443), deny=True)
        r.stop()
        assert r.process.returncode == 0
        case.setdefault("recovered", []).append(dict(pid=r.process.pid, active=info["active"],
            pending=info.get("pending"), receiver="AB"[index], positive=2, blocked=2, exit=r.process.returncode))

    case.update(expectedActive=active, mode=mode)
    verify(int(updated), pending)
    if pending:
        verify(1, False, confirm=True)

def fake(args, stack, case, stage):
    work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    addr = serve(stack, dns.DNSExit, "A", [], threading.Event())
    p = port()
    stub = LO, port()
    while stub[1] == p:
        stub = LO, port()
    sink = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sink.bind((LO, 0))
    up = [dict(protocol="udp", server=LO, port=sink.getsockname()[1])]
    cfg = dict(schema=1, revision="a", listen=f"{LO}:{p}", final="block",
               nodes=[dict(id="A", type="socks5", server=LO, port=addr[1])],
               rules=[dict(id="dns", domains=["test"], target="A")],
               dns=dict(listen="%s:%d"%stub, fakePath=str(work/"fake.db"), direct=up, proxy=up, ipv6=True))
    r = Runner(args.binary, work)
    stack.callback(r.stop)
    r.write(cfg)
    r.start()
    assert dns.lookup(stub, "first.test") == "198.18.0.1"
    r.stop()
    target = launch(args.instrumented, work, stage, stack)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(dns.question("second.test", 1), stub)
        interrupt(target, stage, case)
    r.start()
    # Ask for a third name first, so a missing or double-advanced cursor
    # cannot be hidden by allocating the same ID on retry.
    addresses = [dns.lookup(stub, name+".test") for name in ("third", "first", "second")]
    assert addresses == (["198.18.0.3", "198.18.0.1", "198.18.0.2"] if stage == "assigned" else
                         ["198.18.0.2", "198.18.0.1", "198.18.0.3"])
    assert dns.lookup(stub, "first.test", 28) == "2001:2::1"
    for ip in addresses:
        download((LO, p), (ip, 80), "A")
    r.stop()
    case.update(mode="fake", recovered=addresses, normalExit=r.process.returncode)


@contextlib.contextmanager
def deny_replacement(folder, target):
    if os.name == "nt":
        with open(target, "rb"):
            yield "sharingDenied"
    else:
        filler = folder/"filler"
        # folder is an isolated, disposable 1 MiB tmpfs mount.
        try:
            with filler.open("wb", buffering=0) as f:
                for _ in range(512):
                    f.write(bytes(4096))
        except OSError as error:
            import errno
            if error.errno != errno.ENOSPC:
                raise
        assert os.statvfs(folder).f_bavail == 0
        yield "ENOSPC"
        filler.unlink()


def refused(args, stack, case):
    folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    if os.name != "nt":
        # The mount root replaces the private directory and must satisfy the
        # same IPC ownership and permissions checks before filling the fs.
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=1M,mode=0700", "tmpfs", folder], check=True)
        stack.callback(subprocess.run, ["umount", folder], check=True)
    gate = threading.Event()
    events = []
    exits = [serve(stack, Exit, n, events, gate) for n in "AB"]
    proxy, dest = (LO, port()), (LO, 8443)
    cfg = dict(schema=1, revision="a", listen="%s:%d"%proxy, final="A",
               nodes=[dict(id=n, type="socks5", server=LO, port=p) for n, (_, p) in zip("AB", exits)])
    r = Runner(args.binary, folder)
    stack.callback(r.stop)
    stack.callback(gate.set)
    r.write(cfg)
    r.start()
    sock, response, start = download(proxy, dest, "A", True)
    stack.callback(sock.close)
    stack.callback(response.close)
    before = sha(r.state)
    c = dict(cfg, base="a", revision="b", final="B")
    with deny_replacement(folder, r.state) as failure:
        denied = r.call("apply", c, code=2)
        assert denied["error"]["code"] == "commit_failed" and denied["active"] == "a"
        download(proxy, dest, "A")
    assert sha(r.state) == before and not list(folder.glob(".obhod-commit-*"))
    assert r.call("apply", c)["active"] == "b"
    download(proxy, dest, "B")
    gate.set()
    digest = hashlib.sha256(start+response.read()).hexdigest()
    assert digest == hashlib.sha256(DATA).hexdigest()
    r.stop()
    case.update(mode=failure, code=denied["error"]["code"], active=denied["active"],
                exit=r.process.returncode, sha256=digest, receivers=[e[0] for e in events])
    assert case["receivers"] == ["A", "A", "B"]


def run(args, report):
    if os.name == "posix":
        if os.getpid() != 1 or socket.if_nameindex() != [(1, "lo")]:
            raise RuntimeError("use unshare -m -n -p -f --mount-proc")
        subprocess.run(["mount", "--make-rprivate", "/"], check=True)
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    gate = threading.Event()
    cases = dict(apply=["prepare", "created", "written", "synced", "renamed", "published", "receipt"],
                 normal=["acked"], confirm=["recoverPending", "synced", "renamed"],
                 fake=["sequence", "reverse", "forward", "assigned"], refusal=["denied"])
    with contextlib.ExitStack() as fixtures:
        exits = [serve(fixtures, Exit, n, [], gate) for n in "AB"]
        for mode, points in cases.items():
            for stage in points:
                case = dict(mode=mode, stage=stage, result="FAIL")
                report["cases"].append(case)
                try:
                    with contextlib.ExitStack() as stack:
                        if mode == "fake":
                            fake(args, stack, case, stage)
                        elif mode == "refusal":
                            refused(args, stack, case)
                        else:
                            exercise(args, stack, exits, case, stage, mode)
                    case["result"] = "PASS"
                except Exception:
                    case["error"] = traceback.format_exc(limit=4)
                print(mode, stage, case["result"], flush=True)
                args.output.write_text(json.dumps(report, indent=2)+"\n")
    assert all(x["result"] == "PASS" for x in report["cases"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    cmd = p.add_subparsers(dest="cmd", required=True)
    builder = cmd.add_parser("build")
    builder.add_argument("output", type=Path)
    builder.add_argument("--target", choices=["linux", "windows"], required=True)
    builder.add_argument("--tags", required=True)
    check = cmd.add_parser("run")
    check.add_argument("binary", type=Path)
    check.add_argument("instrumented", type=Path)
    check.add_argument("output", type=Path)
    args = p.parse_args()
    if not __debug__:
        raise ValueError("assertions required")
    if args.cmd == "build":
        build(args)
        return
    data = dict(result="FAIL", binary=sha(args.binary), overlay=sha(args.instrumented),
                platform=platform.platform(), cases=[])
    run(args, data)
    data["result"] = "PASS"
    args.output.write_text(json.dumps(data, indent=2)+"\n")


if __name__ == "__main__":
    main()
