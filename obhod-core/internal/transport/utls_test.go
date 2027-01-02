//go:build with_utls

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	utls "github.com/metacubex/utls"
	"github.com/sagernet/sing-vmess/vless"
)

func TestFingerprintVision(t *testing.T) {
	n := config.Node{UUID: testID, Flow: vless.FlowVision, TLS: &config.TLS{ServerName: "lab.test", Fingerprint: "chrome", Insecure: true}}
	vlessEcho(t, n, "tcp", serveTLS, false)
	n.TLS.Insecure = false
	vlessEcho(t, n, "tcp", serveTLS, true)
}
func TestReality(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.NotFoundHandler())
	origin.EnableHTTP2 = true
	origin.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	origin.StartTLS()
	defer origin.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{Timeout: time.Second}
	tlsConfig := &utls.RealityConfig{ServerNames: map[string]bool{"lab.test": true}, Type: "tcp", Dest: origin.Listener.Addr().String(), DialContext: dialer.DialContext,
		PrivateKey: key.Bytes(), ShortIds: map[[8]byte]bool{{0xca, 0xfe}: true}}
	tlsConfig.SessionTicketsDisabled = true
	wrap := func(c net.Conn) (net.Conn, error) {
		stream, err := utls.RealityServer(t.Context(), c, tlsConfig.Clone())
		if err != nil {
			t.Log("stand-in peer", err)
		}
		return stream, err
	}
	n := config.Node{UUID: testID, Flow: vless.FlowVision, TLS: &config.TLS{ServerName: "lab.test", Fingerprint: "chrome", PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), ShortID: "cafe"}}
	vlessEcho(t, n, "tcp", wrap, false)
	n.TLS.ShortID = "caf0"
	vlessEcho(t, n, "tcp", wrap, true)
}
