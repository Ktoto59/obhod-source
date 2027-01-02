// SPDX-License-Identifier: GPL-3.0-or-later
package owner

import (
	"context"
	"net/netip"
)

func Available() bool                                                               { return false }
func Normalize(string) string                                                       { return "" }
func WithSocket(ctx context.Context, _ string, _, _ netip.AddrPort) context.Context { return ctx }
func From(context.Context) string                                                   { return "" }
