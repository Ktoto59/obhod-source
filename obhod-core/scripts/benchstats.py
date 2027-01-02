# SPDX-License-Identifier: Apache-2.0
"""Measurements of a child process. All sizes are bytes, CPU is seconds."""
import ctypes as c
import http.client
import json
import math
import os
import pathlib
import re
import statistics
import time


HOST_CLOCK = "QueryPerformanceCounter" if os.name == "nt" else "CLOCK_MONOTONIC_RAW"


def host_ns():
    """Elapsed time independent of the adjusted monotonic clock in the WSL lab."""
    if os.name == "nt":
        return time.perf_counter_ns()
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


def host_clock():
    return host_ns() * 1e-9


def percentiles(samples):
    data = sorted(samples)
    if not data:
        return {"n": 0}
    return {"n": len(data), "min": data[0], "mean": statistics.mean(samples),
            **{f"p{p}": data[math.ceil(len(data)*p/100)-1] for p in (50, 95, 99)}, "max": data[-1]}


if os.name == "nt":
    class Counters(c.Structure):
        _fields_ = [("cb", c.c_uint32), ("pagefaults", c.c_uint32)] + [
            (name, c.c_size_t) for name in ("peak", "working", "pagedMax", "paged", "nonpagedMax",
                                            "nonpaged", "committed", "commitMax", "private")]
    kernel = c.WinDLL("kernel32", use_last_error=True)
    processInfo = c.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo

    def sample(child):
        handle = c.c_void_p(int(child._handle))
        info, count = Counters(), c.c_uint32()
        info.cb = c.sizeof(info)
        created, exited, k, u = [c.c_uint64() for _ in range(4)]
        if not (processInfo(handle, c.byref(info), info.cb)
                and kernel.GetProcessHandleCount(handle, c.byref(count))
                and kernel.GetProcessTimes(handle, c.byref(created), c.byref(exited), c.byref(k), c.byref(u))):
            raise c.WinError(c.get_last_error())
        return {"workingSet": info.working, "peak": info.peak, "privateBytes": info.private,
                "handles": count.value, "cpu": (k.value + u.value) / 1e7}
else:
    def sample(child):
        proc = pathlib.Path("/proc") / str(child.pid)
        status = dict(re.findall(r"(VmRSS|VmHWM|VmSwap|RssAnon|Threads):\s+(\d+)", (proc/"status").read_text()))
        stat = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
        return {"rss": int(status["VmRSS"])*1024, "peak": int(status["VmHWM"])*1024,
                "anon": int(status["RssAnon"])*1024, "swap": int(status["VmSwap"])*1024,
                "threads": int(status["Threads"]), "fd": len(os.listdir(proc / "fd")),
                "cpu": (int(stat[11]) + int(stat[12]))/os.sysconf("SC_CLK_TCK")}


def legacy_metrics(debug):
    def get(path):
        conn = http.client.HTTPConnection("127.0.0.1", debug, timeout=3)
        try:
            conn.request("GET", path)
            reply = conn.getresponse()
            raw = reply.read(16 << 20)
            assert reply.status == 200, (path, reply.status)
            return raw.decode("utf-8", "replace")
        finally:
            conn.close()
    stats = get("/debug/pprof/heap?debug=1")
    fields = {k: int(v) for k, v in re.findall(r"^# (\w+) = (\d+)$", stats, re.M)}
    ns = re.search(r"^# PauseNs = \[([0-9 ]+)\]$", stats, re.M)
    return {"heap": fields["HeapAlloc"], "gc": fields["NumGC"],
            "totalAlloc": fields["TotalAlloc"], "mallocs": fields["Mallocs"],
            "pauseNs": sum(map(int, ns[1].split())) if ns else None,
            "pauseSamples": min(256, fields["NumGC"]) if ns else 0,
            "goroutines": json.loads(get("/debug/memory"))["goroutines"]}
