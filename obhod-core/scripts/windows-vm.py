#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
r"""Destructive only inside a disposable Windows x64 lab VM, never the host.

Run elevated on an isolated virtual switch with a default gateway, no uplink
and a clean snapshot. This can load the Wintun driver from the Go executable.
The operator must provision C:\ObhodNativeLab\dedicated.txt beforehand.
"""
import argparse
import contextlib
import ctypes
import hashlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

from accept import DATA, Exit, LO, Runner, download, port, serve

LAB = pathlib.Path(r"C:\ObhodNativeLab")
TUN = "obhod-vm"
TARGET = ("198.51.100.77", 8443)


def ps(script):
    return subprocess.check_output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                    "$ErrorActionPreference='Stop'; " + script], text=True, timeout=20).strip()


def verify():
    if sys.platform != "win32" or not __debug__ or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise SystemExit("NOT_RUN: dedicated Windows amd64 virtual machine required")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("NOT_RUN: test VM administrator required")
    if not (LAB/"dedicated.txt").is_file() or (LAB/"dedicated.txt").read_text("utf-8-sig").strip() != "OBHOD DISPOSABLE WINDOWS VM":
        raise SystemExit("NOT_RUN: missing test VM consent marker")
    model = ps("(Get-CimInstance -ClassName Win32_ComputerSystem).Model")
    if not re.search("Virtual Machine|VirtualBox|VMware|KVM|QEMU|Standard PC .*i440FX|Standard PC .*Q35", model, re.I):
        raise SystemExit("NOT_RUN: not a supported disposable VM")
    if adapter() or adapter("obhod-tun") or (LAB/"native-proxy.state").exists():
        raise SystemExit("BLOCKED: previous test still owns network resources")
    return model


def adapter(name="obhod-vm"):
    if name not in ("obhod-vm","obhod-tun"):
        raise ValueError("unexpected test adapter")
    return ps("(Get-NetAdapter -IncludeHidden -Name '"+name+"' -ErrorAction SilentlyContinue).ifIndex")


def lan_proxy():
    # Compare locally only. Never log previous proxy values.
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
        def field(name, empty):
            try:
                return winreg.QueryValueEx(key, name)[0] or empty
            except FileNotFoundError:
                return empty
        return field("ProxyEnable", 0), field("ProxyServer", ""), field("ProxyOverride", ""), field("AutoConfigURL", "")


def wininet_request(expected):
    from ctypes import c_uint32 as DWORD, c_void_p as HANDLE, c_wchar_p as WSTR
    api = ctypes.WinDLL("wininet", use_last_error=True)
    api.InternetOpenW.argtypes = [WSTR, DWORD, WSTR, WSTR, DWORD]
    api.InternetOpenW.restype = HANDLE
    api.InternetOpenUrlW.argtypes = [HANDLE, WSTR, WSTR, DWORD, DWORD, ctypes.c_size_t]
    api.InternetOpenUrlW.restype = HANDLE
    api.InternetCloseHandle.argtypes = [HANDLE]
    api.InternetReadFile.argtypes = [HANDLE, HANDLE, DWORD, ctypes.POINTER(DWORD)]
    with contextlib.ExitStack() as stack:
        handle = api.InternetOpenW("ObhodVM", 0, None, None, 0)
        assert handle
        stack.callback(api.InternetCloseHandle, handle)
        url = "http://%s:%d/probe" % TARGET
        request = api.InternetOpenUrlW(handle, url, None, 0, 0x84000000, 0)
        assert request
        stack.callback(api.InternetCloseHandle, request)
        buf, n = ctypes.create_string_buffer(64), DWORD()
        assert api.InternetReadFile(request, buf, len(buf), ctypes.byref(n))
        assert buf.raw[:n.value] == expected.encode()


def main(binary, mode):
    model = verify()
    before = lan_proxy()
    if mode=="ui-tun":
        root=pathlib.Path(__file__).resolve().parents[2]
        electron=root/"node_modules/electron/dist/electron.exe"
        if not electron.is_file() or not (root/"scripts/native-windows-lab.js").is_file():
            raise SystemExit("BLOCKED: install client test dependencies in the workspace first")
        binary=pathlib.Path(binary).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir=LAB) as work:
            report=pathlib.Path(work)/"ui-tun.json"
            env=dict(os.environ,OBHOD_NATIVE_BINARY=str(binary),OBHOD_NATIVE_VM_REPORT=str(report),
                     OBHOD_LAB_PROXY="",OBHOD_NATIVE_VM_PYTHON=sys.executable)
            subprocess.run([str(electron),".","--native-ui-lab","--dedicated-vm-tun"],cwd=root,
                           env=env,check=True,timeout=300,stdout=sys.stderr)
            result=json.loads(report.read_text(encoding="utf-8"))
            assert result["result"]=="PASS" and result["ifIndex"] and result["mode"]=="tun"
        for _ in range(20):
            if not adapter("obhod-tun"):
                break
            time.sleep(.5)
        assert not adapter("obhod-tun") and before==lan_proxy()
        result.update(model=model,systemRestored=True)
        return result
    events, gate = [], threading.Event()
    with contextlib.ExitStack() as stack:
        runner = Runner(binary, stack.enter_context(tempfile.TemporaryDirectory(dir=LAB)))
        exits = {n: serve(stack, Exit, n, events, gate) for n in ("A", "B")}
        addr = (LO, port())
        def config(rev, base, name):
            rule = dict(id="destination", cidrs=["198.51.100.0/24"], target=name)
            doc = dict(schema=1, revision=rev, base=base, mode=mode, listen="%s:%d" % addr,
                       nodes=[dict(id=n, type="socks5", server=h, port=p) for n, (h,p) in exits.items()],
                       rules=[rule], final="block")
            if mode == "tun":
                rule["process"] = str(pathlib.Path(sys.executable).resolve())
                doc["tun"] = dict(name=TUN, stack="system", addresses=["172.19.0.1/30"], routes=["198.51.100.0/24"])
            return doc

        def system(action):
            return runner.call("system-proxy", args=["-action", action, "-state", str(LAB/"native-proxy.state"),
                                                      "-port", str(addr[1])])

        runner.write(config("first", "", "A"))
        stack.callback(runner.stop)
        first = runner.start()
        if mode == "system-proxy":
            stack.callback(system, "restore")
            system("enable")
            assert lan_proxy()[:2] == (1, "%s:%d" % addr)
            system("check")
            wininet_request("A")
            def request(label, slow=False):
                return download(addr, TARGET, label, slow)
            index = ""
        else:
            import importlib.util
            spec = importlib.util.spec_from_file_location("tun_lab", pathlib.Path(__file__).with_name("tun-lab.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            request = module.request
            index = adapter()
            assert index and ps("(Find-NetRoute -RemoteIPAddress '198.51.100.77' | Select-Object -First 1).InterfaceIndex") == index
            udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            module.send(udp, "A")
        stack.callback(gate.set)
        sock, response, prefix = request("A", True)
        after = runner.call("apply", config("second", "first", "B"))
        assert after["pid"] == first["pid"] and after["started"] == first["started"] and after["oldFlows"] >= 1
        request("B")
        denied = runner.call("apply", config("bad", "second", "missing"), 2)
        assert denied["active"] == "second"
        assert runner.call("reconcile")["active"] == "second"
        request("B")
        if mode == "system-proxy":
            wininet_request("B")
        else:
            module.send(udp, "A")
            module.send(stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)), "B")
            assert index == adapter()
        gate.set()
        checksum = hashlib.sha256(prefix + response.read()).hexdigest()
        response.close()
        sock.close()
        assert checksum == hashlib.sha256(DATA).hexdigest()
        if mode == "system-proxy":
            runner.process.kill()
            runner.process.wait(5)
            system("check")
            assert runner.start()["active"] == "second"
            system("enable")
            wininet_request("B")
    assert before == lan_proxy()
    for _ in range(10):
        if not adapter():
            break
        time.sleep(.5)
    else:
        raise AssertionError("TUN remains after shutdown")
    return dict(result="PASS", model=model, mode=mode, events=events, applied=after,
                checksum=checksum, ifindex=index, systemRestored=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("mode", choices=["system-proxy", "tun","ui-tun","check-vm"])
    args=parser.parse_args()
    if args.mode=="check-vm":
        print(verify())
    else:
        print(json.dumps(main(**vars(args)), indent=2))
