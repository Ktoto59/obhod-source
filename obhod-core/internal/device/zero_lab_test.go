//go:build native_memory_lab

// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/udpnat2"
)

// A zero-byte UDP datagram is a message. It is not a stream EOF.
func TestEmptyNATPacket(t *testing.T) {
	e, err := core.New([]byte(`{"schema":1,"revision":"a","listen":"127.0.0.1:18081","final":"direct"}`), persist.File{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	driver := &Driver{engine: e, dnsWorkers: make(chan struct{}, 1), cancel: cancel}
	defer driver.Close()
	back := make(packetSink, 2)
	nat := udpnat.New(driver, func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
		return true, ctx, back, nil
	}, time.Minute, false)
	dst := packetEndpoint(t, false)
	src := M.ParseSocksaddr("192.0.2.1:9000")
	for _, data := range [][]byte{{1}, {}, {2}} {
		nat.NewPacket([][]byte{data}, src, dst, nil)
		select {
		case packet := <-back:
			if packet.to != dst || packet.hash != sha256.Sum256(data) {
				t.Fatal("wrong packet")
			}
		case <-time.After(time.Second):
			t.Fatalf("lost datagram of size %d", len(data))
		}
	}
}
