// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/owner"
	M "github.com/sagernet/sing/common/metadata"
)

// Real sockets, Windows owner tables and a TUN-mode engine. No device or route
// is created. The separate VM test exercises the driver and packet stack.
func TestApplicationRules(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := fixture()
	c.Mode = "tun"
	c.Tun = &config.Tun{Name: "lab-only", Stack: "system", Addresses: []string{"172.19.0.1/30"}, Routes: []string{"0.0.0.0/0"}}
	c.Final = "direct"
	c.Rules = []config.Rule{
		{ID: "app", Process: strings.ToUpper(exe), Target: "A"},
		{ID: "list", Domains: []string{"selected.test"}, Target: "B"},
	}
	e, _ := start(t, c)
	dst := M.ParseSocksaddr("selected.test:443")
	if _, err = e.Acquire(t.Context(), "tcp", dst); err == nil {
		t.Fatal("unattributed protected application went through")
	}
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	ctx := owner.WithSocket(t.Context(), "udp", M.AddrPortFromNet(u.LocalAddr()), dst.AddrPort())
	f, err := e.Acquire(ctx, "udp", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Release()
	if f.node.Spec.ID != "A" {
		t.Fatal("owner priority")
	}
	s := e.current.Load()
	if r := s.route("udp", dst, exe, true).out; r == nil || r.Spec.ID != "B" {
		t.Fatal("DNS list priority")
	}
	c.Base, c.Revision = "a", "b"
	c.Rules[0].Target = "direct"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
		t.Fatal(r)
	}
	next, err := e.Acquire(ctx, "udp", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Release()
	if next.node.Spec.ID != "direct" || f.node.Spec.ID != "A" || f.Context.Err() != nil {
		t.Fatal("hot update changed existing session")
	}
	c.Base, c.Revision = "b", "c"
	c.Rules[0].Target = "block"
	c.Rules[0].Immediate = true
	if r := e.Change("apply", wire(c), "", ""); r.Error != nil || f.Context.Err() == nil || next.Context.Err() == nil {
		t.Fatal("application revocation failed", r)
	}
}
