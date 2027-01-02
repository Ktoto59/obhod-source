#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproduce the adapted Vision writer against a checksummed sing-vmess module."""
import json
from pathlib import Path
import re
import subprocess

version = 'v0.2.9-0.20261019223527-a0c58542bd9d'
module = json.loads(subprocess.check_output(['go', 'mod', 'download', '-json', 'github.com/sagernet/sing-vmess@'+version]))
if module['Sum'] != 'h1:K93710Sq6/TFl3GVs+NclQ3I+KPXFLluSsUFC0Sm0N8=':
    raise ValueError('unexpected sing-vmess sum')
src = Path(module['Dir'])
out = Path(__file__).resolve().parents[1] / 'internal/vision'
out.mkdir(exist_ok=True)
(out / 'LICENSE').write_bytes((src / 'LICENSE').read_bytes())
for name in ('constant.go', 'vision.go', 'vision_utls.go'):
    data = (src / 'vless' / name).read_text()
    data = data.replace('package vless', '''// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
// From sing-vmess/vless a0c58542bd9d. On 2026-12-30 isolated Vision,
// retained the Go pointer across calls and checked field types before unsafe.Add.
// Local receiver handles fragmented headers. Share only a synchronized
// snapshot of the duplex filter. Initialize all transmitted padding.
// Reproduce with scripts/import-vision.py.
package vision''')
    data = data.replace('reflectPointer uintptr', 'reflectPointer unsafe.Pointer')
    data = re.sub(r'uintptr\((unsafe.Pointer\([a-zA-Z.]+\))\)', r'\1', data)
    data = data.replace('unsafe.Pointer(reflectPointer + ', 'unsafe.Add(reflectPointer, ')
    data = data.replace('input, _ := reflectType', 'input, ok := reflectType')
    data = data.replace('rawInput, _ := reflectType.FieldByName("rawInput")', '''rawInput, okRaw := reflectType.FieldByName("rawInput")
    if !ok || !okRaw || input.Type != reflect.TypeFor[bytes.Reader]() || rawInput.Type != reflect.TypeFor[bytes.Buffer](){
        return nil,E.New("unsupported TLS field layout")
    }''')
    if name == 'vision.go':
        # receive.go implements the incremental reader and synchronized filter.
        data = data.replace('"io"', '')
        data = data[:data.index('reader ')] + 'receiveState\n' + data[data.index('writer '):]
        data = data[:data.index('withinPaddingBuffers')] + data[data.index('\n}',data.index('withinPaddingBuffers')):]
        data = re.sub(r'^\s*(reader|withinPaddingBuffers|remainingContent|remainingPadding):.*$', '', data, flags=re.M)
        data = data[:data.index('func (c *VisionConn) Read(')] + data[data.index('func (c *VisionConn) Write('):]
        data = data[:data.index('func (c *VisionConn) unPadding(')] + data[data.index('func (c *VisionConn) NeedAdditionalReadDeadline'):]
        head, rest = data.split('func (c *VisionConn) Write(p []byte)')
        write, tail = rest.split('func (c *VisionConn) filterTLS(')
        head = re.sub(r'isPadding\s+bool', '''// Only Write consumes the filter result. Once it sends the final
        // padded block, neither direction needs the filter lock. Incoming
        // framing is independent and still ends on the peer's command.
        isPadding atomic.Bool''', head)
        head = head.replace('return &VisionConn{', 'c := &VisionConn{')
        head = re.sub(r'^\s*isPadding:\s+true,\n', '', head, flags=re.M)
        head = head.replace('}, nil', '}\nc.isPadding.Store(true)\nreturn c, nil')
        write = write[:write.index('if c.numberOfPacketToFilter')] + write[write.index('if c.isPadding {'):]
        write = write.replace('if c.isPadding {', 'if c.isPadding.Load() {\nstate := c.observe(p)')
        write = write.replace('c.isPadding = false', 'c.isPadding.Store(false)')
        for field in ('isTLS','numberOfPacketToFilter','enableXTLS'):
            write = write.replace('c.'+field, 'state.'+field)
        write = re.sub(r'c.padding\(buffer, (\w+)\)',r'c.padding(buffer, \1, state.isTLS)',write)
        data = head+'func (c *VisionConn) Write(p []byte)'+write+'func (c *VisionConn) filterTLS('+tail
        data = data.replace('command byte) *buf.Buffer', 'command byte, isTLS bool) *buf.Buffer')
        data = data.replace('contentLen < 900 && c.isTLS','contentLen < 900 && isTLS')
        data = data.replace('newBuffer.Extend(paddingLen)','clear(newBuffer.Extend(paddingLen))')
    (out / name).write_bytes(subprocess.check_output(['gofmt'], input=data.encode()))
