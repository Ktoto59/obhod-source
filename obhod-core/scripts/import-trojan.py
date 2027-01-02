#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Import only the client wire format from the verified stable source."""
import hashlib
from pathlib import Path
import subprocess
import sys

src = (Path(sys.argv[1]) / 'transport/trojan/protocol.go').read_text(encoding='utf8')
if hashlib.sha256(src.encode()).hexdigest() != 'bd049d86425a458991dc84c5897577216c47f0d9e66fb0947eaf6c63e1743e8a':
    raise ValueError('unexpected sing-box protocol.go')
body = src[:src.index('var _ N.EarlyWriter')]
body = ''.join(line for line in body.splitlines(keepends=True)
               if not any(term in line for term in ('"os"', '"sync"', 'common/bufio', 'common/network', 'CommandMux')))
body += src[src.index('func Key('):src.index('func ClientHandshakeRaw(')]
body += src[src.index('func ClientHandshake('):src.index('func ClientHandshakeBuffer(')]
body += src[src.index('func ClientHandshakePacket('):]
body = body.replace('headerLen := KeyLength + 2*', 'defer payload.Release()\n\theaderLen := KeyLength + 2*')
body = body.replace('"net"', '"io"\n\t"net"')
body = body.replace('func ClientHandshake(conn net.Conn,', 'func ClientHandshake(conn io.Writer, command byte,')
body = body.replace('header.WriteByte(CommandTCP)', 'header.WriteByte(command)')
header = """// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
// Selected 2026-12-30 from SagerNet/sing-box transport/trojan/protocol.go
// at 628cb31ffa79cffffd34c2f9cde6cae044e4fc12. Client functions only.
// ClientHandshakePacket releases the owned payload like WritePacket.
// The opening frame can also be written to a bounded HTTP request body
// using the TCP or UDP command before any application packets arrive.
// Reproduce with scripts/import-trojan.py.
"""
dest = Path(__file__).resolve().parents[1] / 'internal/trojan'
dest.mkdir(exist_ok=True)
(dest/'protocol.go').write_bytes(subprocess.check_output(['gofmt'], input=(header+body).encode()))
