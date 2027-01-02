// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

func TestScopedFilter(t *testing.T) {
	p := &policyState{Owner: "A", Tun: config.Tun{Name: "obhod-tun", Interfaces: []string{"br-lan"}}}
	v := config.Config{Lists: []config.List{{ID: "scoped", Selectors: []config.IPSelector{
		{Network: "udp", Ports: [][2]uint16{{19000, 20000}, {50000, 65535}}, Prefixes: []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/48")}},
		{Ports: [][2]uint16{{443, 443}}, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}},
	}}}, Rules: []config.Rule{{Target: "proxy", Lists: []string{"scoped"}}}}
	a := addresses(&v)
	if len(a.IPv4) != 1 || len(a.IPv6) != 1 || len(a.Scoped[0]) != 2 || len(a.Scoped[1]) != 1 {
		t.Fatal("nft included unqualified prefixes", a)
	}
	pending := addresses(&config.Config{})
	const want = "ip daddr { 198.51.100.0/24 } meta l4proto udp th dport { 19000-20000, 50000-65535 }"
	v6 := "ip6 daddr { 2001:db8::/48 } meta l4proto udp th dport { 19000-20000, 50000-65535 }"
	for _, mode := range []string{"IPv4", "dual", "barrier"} {
		active, next := a, &pending
		if mode == "dual" {
			p.Tun.Routes = []string{"::/0"}
		}
		if mode == "barrier" {
			active, next = pending, &a
		}
		rules := p.filter(active, next, false)
		if mode == "barrier" {
			if !strings.Contains(rules, want+" meta mark !=") {
				t.Fatal("new ports not guarded")
			}
		} else if !strings.Contains(rules, want+" jump steer") ||
			strings.Contains(rules, v6+" counter drop") != (mode == "IPv4") ||
			strings.Contains(rules, v6+" jump steer") != (mode == "dual") {
			t.Fatal(rules)
		}
		if os.Getenv("OBHOD_NFT_TEST") == "1" {
			cmd := exec.Command("nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(rules)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s %s: %v", mode, out, err)
			}
		}
	}
}

func TestFW4Lock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fw4.lock")
	first, err := lockFW4(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if f, err := lockFW4(path, 25*time.Millisecond); err == nil {
		f.Close()
		t.Fatal("accepted competing writer")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := lockFW4(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if f, err := lockFW4(path+".link", 0); err == nil {
		f.Close()
		t.Fatal("followed lock symlink")
	}
}

func TestReconcileReadsFreshHandles(t *testing.T) {
	if _, err := os.Stat("/sbin/fw4"); !errors.Is(err, os.ErrNotExist) {
		t.Skip("only use a private fixture outside OpenWrt")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("FIX", dir)
	stub := `#!/bin/sh
case "$*" in
 "list tables")
  [ -e "$FIX/gap" ] && exit 0
  echo 'table inet fw4'
  if [ -e "$FIX/foreign" ]; then echo 'table inet obhod_native'; fi
 ;;
 "-a list chain inet fw4 "*)
  if [ -e "$FIX/attempt" ]; then id=84; else id=21; fi
  echo "counter accept comment \"owner_A\" # handle $id"
  echo 'counter accept comment "other" # handle 200'
 ;;
 "-t list table inet obhod_native") echo 'chain owner_OTHER {' ;;
 "-f -")
  while read -r rule; do echo "$rule" >>"$FIX/attempt"; done
  if [ ! -e "$FIX/again" ]; then : >"$FIX/again"; exit 1; fi
 ;;
 *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	p := &policyState{Owner: "A", Tun: config.Tun{Name: "lab", Interfaces: []string{"lan"}}}
	if err := p.Reconcile(&config.Config{}); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		data, err := os.ReadFile(filepath.Join(dir, "attempt"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	batches := read()
	for _, chain := range []string{"input", "forward"} {
		for _, id := range []string{"21", "84"} {
			if strings.Count(batches, "delete rule inet fw4 "+chain+" handle "+id+"\n") != 1 {
				t.Fatal(batches)
			}
		}
	}
	if strings.Contains(batches, "handle 200") {
		t.Fatal("foreign rule removed")
	}
	for _, flag := range []string{"foreign", "gap"} {
		if err := os.WriteFile(filepath.Join(dir, flag), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if flag == "foreign" {
			var issue *config.Problem
			if err := p.Reconcile(&config.Config{}); !errors.As(err, &issue) || issue.Code != "firewall_busy" {
				t.Fatal(err)
			}
		} else if err := p.fw4(new(bytes.Buffer), true, true); err == nil {
			t.Fatal("accepted during restart gap")
		}
		if read() != batches {
			t.Fatal("unexpected write")
		}
	}
}
