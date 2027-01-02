#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Loopback receivers for the two static demo profiles. Ctrl-C stops both."""
import contextlib
import socketserver
import threading
from accept import Exit, LO

with contextlib.ExitStack() as stack:
    stop = threading.Event()
    for name, port in (("A",19081),("B",19082)):
        server=stack.enter_context(socketserver.ThreadingTCPServer((LO,port),Exit))
        server.daemon_threads=True
        server.name,server.events,server.gate=name,[],threading.Event()
        server.gate.set()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
    print("127.0.0.1  A 19081  B 19082", flush=True)
    try:
        while not stop.wait(0.5):
            pass
    except KeyboardInterrupt:
        stop.set()
