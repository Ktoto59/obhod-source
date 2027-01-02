#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Recreate the checked-in REALITY handshake from pinned upstream."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys

src = (Path(sys.argv[1]) / 'common/tls/reality_client.go').read_text(encoding='utf-8')
if hashlib.sha256(src.encode()).hexdigest() != 'c4ac64433d5fce2c4f40ad0e49ed73f90259861c2553307fb394559c923f6b68':
    raise ValueError('expected sing-box 628cb31ffa79cffffd34c2f9cde6cae044e4fc12')
main = src[src.index('func (e *RealityClientConfig) ClientHandshake'):src.index('func realityClientFallback')]
main = main.replace('func (e *RealityClientConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error)',
                    'func Connect(ctx context.Context, conn net.Conn, config *utls.Config, id utls.ClientHelloID, publicKeyBytes []byte, shortID [8]byte) (net.Conn, error)')
main = main.replace('e.uClient.ServerName()', 'config.ServerName').replace('e.uClient.id', 'id')
main = main.replace('e.uClient.config.Clone()', 'config.Clone()').replace('e.shortID', 'shortID')
main = main.replace('e.publicKey', 'publicKeyBytes').replace('&realityClientConnWrapper{uConn}', 'uConn')
main = re.sub(r'\tif debug.Enabled \{.*?\n\t\}\n', '', main, flags=re.S)
main = re.sub(r'\t\tgo realityClientFallback.*\n', '', main)
verifier = src[src.index('type realityVerifier'):src.index('type realityClientConnWrapper')]
# Use the DER input supplied to the verifier. The key derivation and signature test are upstream.
verifier = verifier[:verifier.index('\tp, _ :=')] + '''
 if len(rawCerts)==0{return E.New("missing REALITY certificate")}
 certs:=make([]*x509.Certificate,len(rawCerts))
 for i,der:=range rawCerts{cert,err:=x509.ParseCertificate(der);if err!=nil{return err};certs[i]=cert}
''' + verifier[verifier.index('\tif pub, ok'):]
header = '''//go:build with_utls

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
// Adapted 2026-12-30 from SagerNet/sing-box common/tls/reality_client.go
// at 628cb31ffa79cffffd34c2f9cde6cae044e4fc12. See scripts/import-reality.py.
// Changes: standalone parameters, no debug prints, no HTTP fallback goroutine,
// public certificate input instead of private fields, return native uTLS connection.
package reality
import (
 "bytes"
 "context"
 "crypto/aes"
 "crypto/cipher"
 "crypto/ecdh"
 "crypto/ed25519"
 "crypto/hmac"
 "crypto/sha256"
 "crypto/sha512"
 "crypto/x509"
 "encoding/binary"
 "net"
 "time"

 utls "github.com/metacubex/utls"
 "github.com/sagernet/sing/common"
 E "github.com/sagernet/sing/common/exceptions"
 "golang.org/x/crypto/hkdf"
)
'''
out = Path(__file__).resolve().parents[1] / 'internal/reality/client.go'
out.parent.mkdir(exist_ok=True)
out.write_bytes(subprocess.check_output(['gofmt'], input=(header + main + verifier).encode()))
