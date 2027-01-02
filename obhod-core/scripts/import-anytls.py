#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Extract authenticated client framing. No service or application registry."""
import json
from pathlib import Path
import re
import subprocess

module = json.loads(subprocess.check_output(['go','mod','download','-json','github.com/anytls/sing-anytls@v0.0.11']))
if module['Sum'] != 'h1:w8e9Uj1oP3m4zxkyZDewPk0EcQbvVxb7Nn+rapEx4fc=':
    raise ValueError('unexpected anytls module')
src = Path(module['Dir'])
out = Path(__file__).resolve().parents[1] / 'internal/anysession'
out.mkdir(exist_ok=True)
(out/'LICENSE').write_bytes((src/'LICENSE').read_bytes())
header = """// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 anytls <github.com/anytls>
// Adapted 2026-12-30 from sing-anytls v0.0.11. See scripts/import-anytls.py.
// Client framing only. Synchronized state, limited peer padding and payloads.
// Connection retention and its cancelable timer live in internal/transport.
"""

def write(name, data):
    data = data.replace('package session', 'package anysession')
    (out/name).write_bytes(subprocess.check_output(['gofmt'],input=(header+data).encode()))

def read(name):
    return (src/'session'/name).read_text(encoding='utf-8')

def cut(data, start, end, replacement=''):
    offset = data.index(start)
    return data[:offset] + replacement + data[data.index(end, offset):]

write('frame.go',read('frame.go'))
data = read('session.go')
data = cut(data, 'func NewServerSession', 'func (s *Session) Run()')
data = cut(data, 'if !s.isClient {', 'settings :=')
data = cut(data, 'case cmdSYN:', 'case cmdSYNACK:', 'case cmdSYN, cmdSettings: return io.ErrUnexpectedEOF\n')
data = cut(data, 'case cmdSettings:', 'case cmdAlert:')
data = cut(data, '// server\n', '}\n\nfunc NewClientSession')
data = cut(data, 'if s.isClient {\n\t\t\t\t\t\ts.logger.Error', 'buf.Put(buffer)')
data = cut(data, 'if s.isClient {\n\t\t\t\t\t\tif padding.Update', '\n\t\t\t\t}\n\t\t\tcase cmdHeartRequest:',
           'if !validPadding(rawScheme) || !padding.UpdatePaddingScheme(rawScheme,s.padding){return io.ErrUnexpectedEOF}')
data = cut(data, 'if s.dieHook != nil', 's.streamLock.Lock()',
           's.synDoneLock.Lock(); if s.synDone!=nil {s.synDone(); s.synDone=nil}; s.synDoneLock.Unlock()\n')
data = re.sub(r'^\s*(?:var receivedSettingsFromClient bool|dieHook func\(\)|seq\s+uint64|idleSince\s+time.Time|"crypto/md5")\n','\n',data,flags=re.M)
data = data.replace('peerVersion byte','peerVersion atomic.Uint32').replace('s.peerVersion = byte(v)','s.peerVersion.Store(uint32(v))')
data = data.replace('s.peerVersion >= 2','s.peerVersion.Load() >= 2')
data = data.replace('s.buffering = false', 's.connLock.Lock(); s.buffering = false; s.connLock.Unlock()')
data = data.replace('dataLen := len(data)', 'dataLen := len(data); if dataLen > 65535 {return 0,io.ErrShortBuffer}')
write('session.go',data)
data = read('stream.go').split('// HandshakeFailure')[0]
data = data.replace('"github.com/anytls/sing-anytls/pipe"', '"github.com/anytls/sing-anytls/pipe"\n"github.com/sagernet/sing/common/atomic"')
data = data.replace('dieHook func()', '').replace('reportOnce sync.Once', '').replace('dieErr  error', 'dieErr atomic.TypedValue[error]')
data = data.replace('s.dieErr = net.ErrClosed','s.dieErr.Store(net.ErrClosed)').replace('s.dieErr = err','s.dieErr.Store(err)')
data = re.sub(r's\.dieErr(?!\.)','s.dieErr.Load()', data)
data = cut(data, 'func (s *Stream) closeLocally()', 'func (s *Stream) closeWithError', '''func (s *Stream) closeLocally() {
 s.dieOnce.Do(func(){s.dieErr.Store(net.ErrClosed);s.pipeR.Close()})
}
''')
data = cut(data,'if s.dieHook != nil','return s.sess.streamClosed')
write('stream.go',data)
data = (src/'client.go').read_text(encoding='utf-8')
body = data[data.index('b := buf.NewPacket()'):data.index('func (h *Client) Close()')]
body = body.replace('_, err = b.WriteTo(conn)', '_, err := b.WriteTo(conn)')
write('auth.go', '''package anysession
import (
"crypto/sha256"
"encoding/binary"
"net"
"github.com/anytls/sing-anytls/padding"
"github.com/sagernet/sing/common/atomic"
"github.com/sagernet/sing/common/buf"
"github.com/sagernet/sing/common/logger"
)
type Auth struct {passwordSha256 []byte; padding atomic.TypedValue[*padding.PaddingFactory]}
func NewAuth(password string)*Auth {
 '''+data[data.index('pw := sha256.Sum256'):data.index('c.sessionClient =')].replace('&Client{','&Auth{').replace('config.Password','password').replace('dialOut:        config.DialOut,','')+'''
return c
}
func (c *Auth) New(conn net.Conn)(*Session,error){
 if _,err:=c.authenticate(conn);err!=nil{return nil,err}
 s:=NewClientSession(conn,&c.padding,logger.NOP())
 s.Run()
 return s,nil
}
func (c *Auth) authenticate(conn net.Conn)(net.Conn,error){
'''+body)
