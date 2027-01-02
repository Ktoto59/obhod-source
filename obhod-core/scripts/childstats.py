# SPDX-License-Identifier: Apache-2.0
"""Additional aggregate counters for the lab's own child, outside timing intervals.

Nothing in this module takes a PID as input. Never duplicate child handles, query
object names or read process memory. The NT layouts are checked on Windows x64.
A layout change must invalidate the diagnostic instead of mislabelling types.
"""
import collections
import ctypes as c
import functools
import os
from pathlib import Path
import re
import struct
import subprocess


if os.name == "nt":
    nt = c.WinDLL("ntdll")
    kernel = c.WinDLL("kernel32", use_last_error=True)
    query_memory = kernel.VirtualQueryEx
    query_memory.restype = c.c_size_t
    query_memory.argtypes = (c.c_void_p, c.c_void_p, c.c_void_p, c.c_size_t)

    class Region(c.Structure):
        _fields_ = [("base", c.c_void_p), ("allocation", c.c_void_p), ("flags", c.c_uint32),
                    ("partition", c.c_uint16), ("size", c.c_size_t), ("state", c.c_uint32),
                    ("protect", c.c_uint32), ("kind", c.c_uint32)]


def query_api(fn, handle, field):
    assert c.sizeof(c.c_void_p) == 8
    size = 65536
    while size <= 16 << 20:
        buf, used = c.create_string_buffer(size), c.c_uint32()
        status = fn(handle, field, buf, size, c.byref(used)) & 0xffffffff
        if status == 0:
            assert used.value <= size
            return buf
        if status not in (0xc0000004, 0xc0000023, 0x80000005):
            raise OSError(f"{fn.__name__} returned {status:#x}")
        size = max(used.value, size*2)
    raise ValueError("unexpectedly large statistics buffer")


@functools.lru_cache(1)
def types():
    # ObjectTypesInformation is the OS type dictionary, not an object list.
    buf = query_api(nt.NtQueryObject, None, 3)
    count, = struct.unpack_from("<I", buf)
    assert 0 < count < 256
    pos, names = 8, {}
    for _ in range(count):
        length, capacity, ptr = struct.unpack_from("<HH4xQ", buf, pos)
        index = buf[pos+90][0]
        start = ptr - c.addressof(buf)
        assert start == pos+104 and start+capacity <= len(buf)
        assert 0 < length <= capacity and index not in names
        names[index] = buf[start:start+length].decode("utf-16le")
        pos = (start + capacity + 7) & ~7
    assert {"File", "Event", "Thread", "Process"}.issubset(names.values())
    return names


def handle_counts(handle):
    names = types()
    # ProcessHandleInformation returns a single process's table. Only type
    # numbers are aggregated. No per-handle values go to disk.
    buf = query_api(nt.NtQueryInformationProcess, handle, 51)
    count, = struct.unpack_from("<Q", buf)
    assert 0 < count and 16 + count*40 <= len(buf)
    result = collections.Counter()
    for i in range(count):
        kind, = struct.unpack_from("<I", buf, 16+i*40+28)
        result[names[kind]] += 1
    return dict(result)


def regions(handle):
    assert c.sizeof(Region) == 48
    info = Region()
    labels = {0x20000: "private", 0x40000: "mapped", 0x1000000: "image"}
    ret = {k: collections.Counter() for k in ("commit", "reserve")}
    address = 0
    while True:
        n = query_memory(handle, address, c.byref(info), c.sizeof(info))
        if not n:
            if address and c.get_last_error() == 87:
                break
            raise c.WinError(c.get_last_error())
        assert n == c.sizeof(info) and info.size and (info.base or 0) == address
        if info.state in (0x1000, 0x2000):
            ret["commit" if info.state == 0x1000 else "reserve"][labels[info.kind]] += info.size
        else:
            assert info.state == 0x10000
        address += info.size
    return {name: dict(counts) for name, counts in ret.items()}


def child_details(child, threads=False):
    assert isinstance(child, subprocess.Popen) and child.poll() is None
    if os.name == "nt":
        handle = c.c_void_p(int(child._handle))
        ret = dict(handleTypes=handle_counts(handle), addressSpace=regions(handle))
        if threads:
            cmd = f"(Get-Process -Id {child.pid} -ErrorAction Stop).Threads.Count"
            ret["osThreads"] = int(subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd],
                creationflags=subprocess.CREATE_NO_WINDOW, timeout=10))
        return ret
    root = Path("/proc") / str(child.pid)
    pss = re.search(r"^Pss:\s+(\d+)", (root/"smaps_rollup").read_text(), re.M)
    available = re.search(r"^MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(), re.M)
    ret = dict(pss=int(pss[1])*1024 if pss else None, hostAvailable=int(available[1])*1024)
    cg = (root/"cgroup").read_text().strip()
    if cg.startswith("0::/") and ".." not in cg:
        path = Path("/sys/fs/cgroup") / cg[4:]
        if (path/"memory.events").is_file():
            ret["memoryEvents"] = dict((k, int(v)) for k, v in (
                row.split() for row in (path/"memory.events").read_text().splitlines()))
    return ret
