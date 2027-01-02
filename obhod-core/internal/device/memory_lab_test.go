//go:build native_memory_lab

// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/udpnat2"
)

type packetObservation struct {
	to   M.Socksaddr
	hash [32]byte
}
type packetSink chan packetObservation

func (s packetSink) WritePacket(b *buf.Buffer, to M.Socksaddr) error {
	defer b.Release()
	s <- packetObservation{to, sha256.Sum256(b.Bytes())}
	return nil
}

func packetEndpoint(t *testing.T, dnsServer bool) M.Socksaddr {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { c.Close(); <-done })
	go func() {
		defer close(done)
		data := make([]byte, 65535)
		for {
			n, peer, err := c.ReadFromUDPAddrPort(data)
			if err != nil {
				return
			}
			if dnsServer && n >= 12 {
				data[2] |= 0x80
			}
			if _, err = c.WriteToUDPAddrPort(data[:n], peer); err != nil {
				return
			}
		}
	}()
	return M.SocksaddrFromNet(c.LocalAddr()).Unwrap()
}

// TestPacketMemory uses sing's actual per-source NAT path for system/gVisor.
// 26 active echo destinations plus 102 DNS-only sources at the default limit.
// No forced GC. Samples and profiles stay outside the production process.
func TestPacketMemory(t *testing.T) {
	echo, server := packetEndpoint(t, false), packetEndpoint(t, true)
	up := []config.Upstream{{Protocol: "udp", Server: server.Addr.String(), Port: server.Port}}
	c := config.Config{Schema: 1, Revision: "r1", Listen: "127.0.0.1:18080", Final: "direct", DNS: &config.DNS{Direct: up, Proxy: up}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := core.New(raw, persist.File{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithCancel(t.Context())
	driver := &Driver{engine: e, dnsWorkers: make(chan struct{}, 64), cancel: cancel}
	defer driver.Close()
	back := make(packetSink, 1)
	nat := udpnat.New(driver, func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
		return true, ctx, back, nil
	}, time.Minute, false)
	var mem runtime.MemStats
	start := time.Now()
	sample := func(stage string) {
		status := e.Status(false)
		runtime.ReadMemStats(&mem)
		record := map[string]any{"phase": stage, "us": time.Since(start).Microseconds(), "sources": driver.udpSources.Load(), "destinations": status.UDP,
			"goroutines": runtime.NumGoroutine(), "heap": mem.HeapAlloc, "inuse": mem.HeapInuse, "idle": mem.HeapIdle, "released": mem.HeapReleased,
			"stack": mem.StackInuse, "stackSys": mem.StackSys, "sys": mem.Sys, "total": mem.TotalAlloc, "gc": mem.NumGC, "pause": mem.PauseTotalNs}
		j, _ := json.Marshal(record)
		fmt.Printf("SAMPLE %s\n", j)
		if out := os.Getenv("OBHOD_TEST_PROFILES"); out != "" {
			f, err := os.Create(filepath.Join(out, stage+".prof"))
			if err != nil {
				t.Fatal(err)
			}
			if err = pprof.Lookup("heap").WriteTo(f, 0); err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	sample("initial")
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	sent := 0
	send := func(source int, dst M.Socksaddr, data, expected []byte) {
		src := M.ParseSocksaddrHostPort("192.0.2.2", uint16(10000+source))
		deadline.Reset(4 * time.Second)
		nat.NewPacket([][]byte{data}, src, dst, nil)
		select {
		case got := <-back:
			if got.to != dst || got.hash != sha256.Sum256(expected) {
				t.Fatalf("wrong datagram %d src=%d want=%s got=%s", sent, source, dst, got.to)
			}
		case <-deadline.C:
			t.Fatalf("lost datagram %d src=%d bytes=%d", sent, source, len(data))
		}
		sent++
	}
	for i := 0; i < 26; i++ {
		data := bytes.Repeat([]byte{byte(i + 1)}, 96)
		send(i, echo, data, data)
	}
	sample("echo")
	question := M.ParseSocksaddr("192.0.2.53:53")
	q := new(dns.Msg).SetQuestion("sample.lab.test.", dns.TypeA)
	query := func(i int) {
		q.Id = uint16(i + 1)
		wire, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		reply := bytes.Clone(wire)
		reply[2] |= 0x80
		send(26+i%102, question, wire, reply)
	}
	for i := 0; i < 102; i++ {
		query(i)
	}
	sample("all")
	for i := 102; i < 4198; i++ {
		query(i)
	}
	sample("busy")
	for _, n := range []int{1, 511, 1500, 16384, 32769, 65507} {
		data := bytes.Repeat([]byte{byte(n % 251)}, n)
		send(0, echo, data, data)
	}
	if sent != 4230 || driver.udpSources.Load() != 128 || e.Status(false).UDP != 26 {
		t.Fatalf("incomplete workload sent=%d sources=%d udp=%d", sent, driver.udpSources.Load(), e.Status(false).UDP)
	}
	sample("end")
	driver.Close()
	if driver.udpSources.Load() != 0 || e.Status(false).UDP != 0 || len(driver.dnsWorkers) != 0 {
		t.Fatal("resources not released")
	}
	sample("closed")
	runtime.KeepAlive(nat)
}
