// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"reflect"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

func serverName(n config.Node) string {
	if n.TLS.ServerName != "" {
		return n.TLS.ServerName
	}
	return n.Server
}
func validateTLS(n config.Node, path string) error {
	t := n.TLS
	if !config.ValidHost(serverName(n)) {
		return config.Invalid(path+".tls.serverName", "invalid TLS name")
	}
	if t.Fingerprint != "" || t.PublicKey != "" || t.ShortID != "" {
		return validateUTLS(t, path+".tls")
	}
	return nil
}
func secure(ctx context.Context, c net.Conn, n config.Node) (net.Conn, error) {
	if n.TLS == nil {
		return c, nil
	}
	if n.TLS.Fingerprint != "" {
		return fingerprintTLS(ctx, c, n)
	}
	conn := tls.Client(c, &tls.Config{ServerName: serverName(n), InsecureSkipVerify: n.TLS.Insecure, MinVersion: tls.VersionTLS12, NextProtos: protocols(n)})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if n.Transport != nil && !negotiated(n, conn.ConnectionState().NegotiatedProtocol) {
		return nil, ErrNetwork
	}
	return conn, nil
}

// The pinned Vision implementation accesses these two unexported fields.
// Reject an incompatible Go or uTLS layout before starting any flow.
func visionLayout(t *config.TLS) bool {
	typ := reflect.TypeFor[tls.Conn]()
	if t.Fingerprint != "" {
		typ = utlsLayout()
	}
	if typ == nil {
		return false
	}
	input, ok := typ.FieldByName("input")
	raw, ok2 := typ.FieldByName("rawInput")
	return ok && ok2 && input.Type == reflect.TypeFor[bytes.Reader]() && raw.Type == reflect.TypeFor[bytes.Buffer]()
}
