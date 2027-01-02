//go:build native_nft_lab

// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	M "github.com/sagernet/sing/common/metadata"
)

// Same synthetic SRS produced by the bundled compiler as TestScopedDestinations.
// Compare both implementations against a table, not just against each other.
const voiceFixture = "U1JTAnjaYmVgYmBkAAMHCENq1apVfKk5BbmJFal6qcmZ+WVc/xkYGBmZS1MK2KBKGZhYjhmnMICIegEFRt4dMDNAACrwHw64GLlNDQwMDKzMTE2NTTENY2Q5zVDIACJASg0tQUqNQBogSkuSkZUeYGBiABH/OZkYdyv85mLitDAxMbCyMDExBbHMrCxMTEEakbQcM05ZACL2/2cABAAA//8cMzRH"

func TestReferenceNFT(t *testing.T) {
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if prev := os.Getenv("OBHOD_NFT_PARENT_NS"); prev == "" {
		file, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.Command("unshare", "-n", "-m", "-p", "-f", "--mount-proc", file, "-test.run=^TestReferenceNFT$", "-test.v", "-test.timeout=45s")
		child.Env = append(os.Environ(), "OBHOD_NFT_PARENT_NS="+ns)
		out, err := child.CombinedOutput()
		t.Log(string(out))
		if err != nil {
			t.Fatal(err)
		}
		return
	} else if prev == ns || os.Getpid() != 1 {
		t.Fatal("require fresh network and PID namespaces")
	}
	for _, args := range []string{
		"link set lo up", "link add lab0 type dummy", "link set lab0 up",
		"addr add 192.0.2.250/32 dev lab0", "-6 addr add 2001:db8:4::1/128 dev lab0 nodad",
		"route add default dev lab0", "-6 route add default dev lab0",
	} {
		if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %s %v", args, out, err)
		}
	}
	batch := func(input string) {
		t.Helper()
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(input)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
	}
	// An independent before/after counter pair makes a lost packet distinct
	// from an unmarked one. No router, external transport, or capture needed.
	batch(fmt.Sprintf("table inet observe {\nchain early { type filter hook output priority -150; policy accept; oifname \"lab0\" meta l4proto { tcp, udp } counter; }\nchain late { type filter hook output priority -148; policy accept; oifname \"lab0\" meta mark %d counter return; oifname \"lab0\" meta l4proto { tcp, udp } counter; }\n}\n", selectMark))
	countRE := regexp.MustCompile("counter packets ([0-9]+)")
	counts := func() [3]int {
		out, err := exec.Command("nft", "list", "table", "inet", "observe").Output()
		if err != nil {
			t.Fatal(err)
		}
		m := countRE.FindAllSubmatch(out, -1)
		if len(m) != 3 {
			t.Fatalf("counters: %s", out)
		}
		var n [3]int
		for i := range m {
			n[i], _ = strconv.Atoi(string(m[i][1]))
		}
		return n
	}
	tests := []struct {
		addr, net        string
		port             uint16
		list, restricted bool
	}{
		{"198.51.100.30", "udp", 49999, false, false},
		{"198.51.100.30", "udp", 50000, true, true},
		{"198.51.100.30", "udp", 50001, true, false},
		{"198.51.100.30", "udp", 65535, true, true},
		{"198.51.100.30", "tcp", 50000, false, false},
		{"198.51.100.130", "udp", 59999, false, false},
		{"198.51.100.160", "tcp", 8080, true, false},
		{"198.51.100.160", "udp", 50000, true, true},
		{"2001:db8:1::1", "udp", 65000, true, false},
		{"2001:db8:1::1", "udp", 65535, true, true},
		{"2001:db8:1::1", "tcp", 65000, false, false},
		{"203.0.113.4", "udp", 18999, false, false},
		{"203.0.113.4", "udp", 19000, true, true},
		{"203.0.113.4", "udp", 20000, true, false},
		{"203.0.113.4", "udp", 20001, false, false},
		{"192.0.2.5", "tcp", 443, true, true},
		{"192.0.2.5", "udp", 443, false, false},
		{"192.0.2.5", "tcp", 8449, true, false},
		{"192.0.2.5", "tcp", 8451, false, false},
	}
	p := &policyState{Owner: "A", Tun: config.Tun{Name: "obhod-tun", Interfaces: []string{"br-lan"}}}
	installed := false
	for _, restricted := range []bool{false, true} {
		r := config.Rule{ID: "voice", Lists: []string{"sites"}, Target: "block"}
		rules := []config.Rule{r}
		if restricted {
			rules[0].Network, rules[0].Ports = "udp", []uint16{65535, 50000, 19000}
			r.ID, r.Network, r.Ports = "web", "tcp", []uint16{443}
			rules = append(rules, r)
		}
		c := config.Config{Schema: 1, Revision: "initial", Final: "direct", Listen: "127.0.0.1:15080", Lists: []config.List{{ID: "sites", SRS: voiceFixture}}, Rules: rules}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		engine, err := core.New(raw, persist.File{}, false)
		if err != nil {
			t.Fatal(err)
		}
		defer engine.Close()
		sets := addresses(engine.Config())
		for _, mode := range []string{"dual", "v4", "barrier"} {
			p.Tun.Routes = []string{"0.0.0.0/0"}
			if mode != "v4" {
				p.Tun.Routes = append(p.Tun.Routes, "::/0")
			}
			if mode == "barrier" {
				batch(p.filter(addresses(&config.Config{}), &sets, installed))
			} else {
				batch(p.filter(sets, nil, installed))
			}
			installed = true
			for _, x := range tests {
				ip := netip.MustParseAddr(x.addr)
				dst := M.SocksaddrFrom(ip, x.port)
				want := x.list
				if restricted {
					want = x.restricted
				}
				f, err := engine.Acquire(t.Context(), x.net, dst)
				if f != nil {
					f.Release()
				}
				if errors.Is(err, transport.ErrDenied) != want || (err != nil && !want) {
					t.Fatalf("Go %v restricted=%t want=%t: %v", x, restricted, want, err)
				}
				before := counts()
				conn, err := net.DialTimeout(x.net, dst.String(), 20*time.Millisecond)
				if conn != nil {
					if x.net == "udp" {
						_, err = conn.Write([]byte{1})
					}
					conn.Close()
				}
				after := counts()
				expect := [3]int{1, 0, 0}
				if !want {
					expect[2]++
				} else if mode != "barrier" && (mode != "v4" || !ip.Is6()) {
					expect[1]++
				}
				for j := range after {
					after[j] -= before[j]
				}
				if after != expect {
					t.Fatalf("nft %v mode=%s restricted=%t counters %v, want %v (socket %v)", x, mode, restricted, after, expect, err)
				}
			}
			t.Logf("mode=%s restricted=%t matches=%d counters=%v", mode, restricted, len(tests), counts())
		}
	}
}
