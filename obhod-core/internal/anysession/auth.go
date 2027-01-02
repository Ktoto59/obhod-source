// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 anytls <github.com/anytls>
// Adapted 2026-12-30 from sing-anytls v0.0.11. See scripts/import-anytls.py.
// Client framing only. Synchronized state, limited peer padding and payloads.
// Connection retention and its cancelable timer live in internal/transport.
package anysession

import (
	"crypto/sha256"
	"encoding/binary"
	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	"net"
)

type Auth struct {
	passwordSha256 []byte
	padding        atomic.TypedValue[*padding.PaddingFactory]
}

func NewAuth(password string) *Auth {
	pw := sha256.Sum256([]byte(password))
	c := &Auth{
		passwordSha256: pw[:],
	}
	// Initialize the padding state of this client
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &c.padding)

	return c
}
func (c *Auth) New(conn net.Conn) (*Session, error) {
	if _, err := c.authenticate(conn); err != nil {
		return nil, err
	}
	s := NewClientSession(conn, &c.padding, logger.NOP())
	s.Run()
	return s, nil
}
func (c *Auth) authenticate(conn net.Conn) (net.Conn, error) {
	b := buf.NewPacket()
	defer b.Release()

	b.Write(c.passwordSha256)
	var paddingLen int
	if pad := c.padding.Load().GenerateRecordPayloadSizes(0); len(pad) > 0 {
		paddingLen = pad[0]
	}
	binary.BigEndian.PutUint16(b.Extend(2), uint16(paddingLen))
	if paddingLen > 0 {
		b.WriteZeroN(paddingLen)
	}

	_, err := b.WriteTo(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}

	return conn, nil
}
