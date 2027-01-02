// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"encoding/base64"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"os"
	"path/filepath"
	"testing"
)

func TestBinarySourceAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site.srs")
	data, err := base64.StdEncoding.DecodeString("U1JTAnjaYmJgYmBk4BBQYGBgYGBaBQErGBgYslaHRq0yTknPzSzKz8lPTtTTK0tNzcvJySwo0MvNTUpMLK2oKE5N1dPT461MyUnNK8lPTi3JLyrgYmbkyszLSy3SLc8vSmFhFIkrSo020LWM1Y7Wi83MK0vMyUxR+c/AwMbIAAHMLMeMUxhAxH+W0wyFzGBCQIGRdwcDKwMcQAX+IwADIAAA///Jczp8")
	if err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) {
		t.Helper()
		if os.WriteFile(path, b, 0600) != nil {
			t.Fatal("fixture failed")
		}
	}
	put(data)
	c := fixture()
	c.Lists = []config.List{{ID: "selection", Path: path, Format: "binary"}}
	c.Rules = []config.Rule{{ID: "from-file", Target: "A", Lists: []string{"selection"}}}
	e, store := start(t, c)
	flow(t, e, "a.protected.example.com:443", "tcp", "A")
	flow(t, e, "198.51.100.88:443", "udp", "A")
	if len(e.Config().Lists[0].Prefixes) != 3 {
		t.Fatal("no nft prefixes")
	}
	c.Revision, c.Base = "b", "a"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "noop" {
		t.Fatal(r)
	}
	put(data[:len(data)-1])
	if r := e.Change("apply", wire(c), "", ""); r.Error == nil || r.Active != "a" {
		t.Fatal(r)
	}
	flow(t, e, "re7.invalid:443", "tcp", "A")
	put([]byte(`{"version":3,"rules":[{"domain_keyword":["needle"],"domain_regex":["^sub[.]lab$"]}]}`))
	if r := e.Change("apply", wire(c), "", ""); r.Error == nil {
		t.Fatal("format mismatch")
	}
	c.Lists[0].Format = "source"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
		t.Fatal(r)
	}
	flow(t, e, "needle.test:443", "tcp", "A")
	flow(t, e, "sub.lab:53", "udp", "A")
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if r := e.Change("rollback", nil, "b", "restored"); r.Error != nil {
		t.Fatal(r)
	}
	e.Close()
	recovered, err := New(nil, store, false)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	flow(t, recovered, "re7.invalid:443", "tcp", "A")
	flow(t, recovered, "[2001:db8:5::4]:443", "tcp", "A")
}
