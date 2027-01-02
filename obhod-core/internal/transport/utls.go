//go:build with_utls

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"reflect"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/reality"
	utls "github.com/metacubex/utls"
)

const UTLS = true

var fingerprints = map[string]utls.ClientHelloID{
	"chrome": utls.HelloChrome_Auto, "firefox": utls.HelloFirefox_Auto, "safari": utls.HelloSafari_Auto,
	"ios": utls.HelloIOS_Auto, "edge": utls.HelloEdge_Auto, "android": utls.HelloAndroid_11_OkHttp,
	"360": utls.Hello360_Auto, "qq": utls.HelloQQ_Auto,
}

func utlsLayout() reflect.Type { return reflect.TypeFor[utls.Conn]() }
func validateUTLS(t *config.TLS, path string) error {
	if _, ok := fingerprints[t.Fingerprint]; !ok {
		return config.Unsupported(path + ".fingerprint")
	}
	if t.PublicKey == "" && t.ShortID == "" {
		return nil
	}
	key, err := base64.RawURLEncoding.DecodeString(t.PublicKey)
	if err != nil || len(key) != 32 {
		return config.Invalid(path+".publicKey", "expected 32-byte REALITY public key")
	}
	if _, err := hex.DecodeString(t.ShortID); err != nil || len(t.ShortID) > 16 {
		return config.Invalid(path+".shortId", "invalid REALITY short ID")
	}
	if t.Insecure || !config.ValidDomain(config.Domain(t.ServerName)) {
		return config.Invalid(path+".serverName", "REALITY requires server name and authentication")
	}
	return nil
}
func fingerprintTLS(ctx context.Context, conn net.Conn, n config.Node) (net.Conn, error) {
	t := n.TLS
	id := fingerprints[t.Fingerprint]
	cfg := &utls.Config{ServerName: serverName(n), InsecureSkipVerify: t.Insecure, MinVersion: utls.VersionTLS12, NextProtos: protocols(n)}
	if t.PublicKey != "" {
		public, _ := base64.RawURLEncoding.DecodeString(t.PublicKey)
		var short [8]byte
		hex.Decode(short[:], []byte(t.ShortID))
		return reality.Connect(ctx, conn, cfg, id, public, short)
	}
	c := utls.UClient(conn, cfg, id)
	if len(cfg.NextProtos) > 0 {
		if err := c.BuildHandshakeState(); err != nil {
			return nil, err
		}
		for _, extension := range c.Extensions {
			if alpn, ok := extension.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = protocols(n)
				if err := c.BuildHandshakeState(); err != nil {
					return nil, err
				}
				break
			}
		}
	}
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if n.Transport != nil && !negotiated(n, c.ConnectionState().NegotiatedProtocol) {
		return nil, ErrNetwork
	}
	return c, nil
}
