//go:build with_wireguard && with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"slices"
	"testing"
)

func wireConfig(t *testing.T) *config.WireGuard {
	t.Helper()
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	peer, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return &config.WireGuard{PrivateKey: base64.StdEncoding.EncodeToString(k.Bytes()), PublicKey: base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()),
		Addresses: []string{"10.66.0.2/32"}, AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1408, Family: "ipv4"}
}

func TestPeerReplacement(t *testing.T) {
	c := fixture()
	c.Nodes[0] = config.Node{ID: "A", Type: "wireguard", Server: "127.0.0.1", Port: 45678, WireGuard: wireConfig(t)}
	c.Limits.MemoryMiB = 20
	e, _ := start(t, c)
	old := flow(t, e, "lab.test:80", "tcp", "A")
	c.Base, c.Revision = "a", "b"
	c.Nodes[0].Port++
	if r := e.Change("apply", wire(c), "", ""); r.Result != "restart_required" || !slices.Contains(r.Plan.Restart, "nodes.A.wireguard") || r.Active != "a" {
		t.Fatal(r)
	}
	c.Base, c.Revision = "b", "c"
	c.Nodes[0].WireGuard = wireConfig(t)
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || r.Pending != "" || old.Context.Err() != nil {
		t.Fatal(r)
	}
	c.Base, c.Revision = "c", "d"
	c.Nodes[0].WireGuard = wireConfig(t)
	if r := e.Change("apply", wire(c), "", ""); r.Error == nil || r.Error.Code != "resource_limit" || r.Active != "c" || old.Context.Err() != nil {
		t.Fatal(r)
	}
	old.Release()
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
		t.Fatal(r)
	}
	c.Nodes[1] = c.Nodes[0]
	c.Nodes[1].ID = "B"
	c.Limits.MemoryMiB = 64
	if r := Validate(wire(c)); r.Error == nil || r.Error.Path != "$.nodes[1].wireguard" {
		t.Fatal(r)
	}
}
