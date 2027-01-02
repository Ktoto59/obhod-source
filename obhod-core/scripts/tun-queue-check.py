#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Calibrate TX counters on a temporary, disconnected TUN without an application."""
import fcntl
import importlib
import json
import os
import platform
import socket
import struct
import sys

burst = importlib.import_module("burst-lab")
tun = burst.tun


def drain(device):
    labels = []
    while True:
        try:
            packet = os.read(device.fileno(), 2048)
        except BlockingIOError:
            return labels
        if not packet:
            raise EOFError("test TUN disappeared")
        assert packet[0] >> 4 == 4 and len(packet) == 156
        labels.append(packet[-1])


def main():
    # TUNSETIFF and ifreq layout here are for the Linux x86_64 lab only.
    if not __debug__ or sys.platform != "linux" or platform.machine() != "x86_64":
        raise RuntimeError("requires Linux x86_64 with assertions and private unshare -n")
    tun.check_isolation()
    with open("/dev/net/tun", "rb+", buffering=0) as device:
        flags = 0x0001 | 0x1000  # IFF_TUN | IFF_NO_PI, no persistence
        fcntl.ioctl(device, 0x400454ca, struct.pack("16sH22x", tun.IFACE.encode(), flags))
        os.set_blocking(device.fileno(), False)
        idx = socket.if_nametoindex(tun.IFACE)
        # Prevent automatic IPv6 link-local traffic on just this temporary
        # calibration link. The product tests use their original TUN settings.
        tun.ip("link", "set", "dev", tun.IFACE, "addrgenmode", "none")
        tun.ip("addr", "add", "172.19.0.1/30", "dev", tun.IFACE)
        tun.ip("link", "set", "dev", tun.IFACE, "txqueuelen", "8", "up")
        tun.ip("route", "add", "198.51.100.0/24", "dev", tun.IFACE)
        assert tun.IFACE in tun.ip("route", "get", tun.TARGET[0])
        assert {name for _, name in socket.if_nameindex()} == {"lo", tun.IFACE}
        trials = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for delayed in (False, True, False):
                first = burst.link_counters(idx)
                assert first["txqlen"] == 8
                received = []
                for i in range(40):
                    assert sender.sendto(bytes([i])*128, tun.TARGET) == 128
                    if not delayed:
                        received.extend(drain(device))
                during = burst.link_counters(idx)
                received.extend(drain(device))
                last = burst.link_counters(idx)
                delta = {k: last[k]-first[k] for k in first if k.startswith("tx_")}
                trials.append(dict(delayed=delayed, sent=40, received=len(received), queue=first["txqlen"],
                                   beforeFinalRead=during["tx_packets"]-first["tx_packets"], **delta))
                assert received == list(range(8 if delayed else 40))
                assert delta["tx_packets"] == len(received) and delta["tx_bytes"] == len(received)*156
                assert delta["tx_dropped"] == 40-len(received) and delta["tx_errors"] == 0
    assert socket.if_nameindex() == [(1, "lo")]
    print(json.dumps(dict(result="PASS", trials=trials)))


if __name__ == "__main__":
    main()
