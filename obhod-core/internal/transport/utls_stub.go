//go:build !with_utls

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"context"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"net"
	"reflect"
)

const UTLS = false

func validateUTLS(_ *config.TLS, path string) error { return config.Unsupported(path + ".fingerprint") }
func fingerprintTLS(_ context.Context, _ net.Conn, _ config.Node) (net.Conn, error) {
	return nil, ErrNetwork
}
func utlsLayout() reflect.Type { return nil }
