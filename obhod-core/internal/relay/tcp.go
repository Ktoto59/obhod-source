// SPDX-License-Identifier: GPL-3.0-or-later
package relay

import (
	"context"
	"net"
	"time"

	"github.com/sagernet/sing/common/bufio"
)

// Copy takes ownership of both connections, propagates TCP FIN independently in
// each direction and waits for both readers to stop before releasing the lease.
func Copy(ctx context.Context, client, upstream net.Conn) error {
	err := bufio.CopyConn(ctx, client, upstream)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Dial limits establishment only. An established stream outlives the deadline.
func Dial(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, network, address)
}
