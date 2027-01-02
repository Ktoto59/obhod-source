// SPDX-License-Identifier: GPL-3.0-or-later
package ruleset

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"io"
	"net/netip"
	"testing"
)

// Fixture from sing-box 1.13.21-obhod.5 rule-set compile, with an exact name,
// both suffix styles, a keyword, an RE2 pattern and mixed IPv4 / IPv6 ranges.
const external = "U1JTAnjaYmJgYmBk4BBQYGBgYGBaBQErGBgYslaHRq0yTknPzSzKz8lPTtTTK0tNzcvJySwo0MvNTUpMLK2oKE5N1dPT461MyUnNK8lPTi3JLyrgYmbkyszLSy3SLc8vSmFhFIkrSo020LWM1Y7Wi83MK0vMyUxR+c/AwMbIAAHMLMeMUxhAxH+W0wyFzGBCQIGRdwcDKwMcQAX+IwADIAAA///Jczp8"

func TestExternal(t *testing.T) {
	s, err := Parse("$.lists[0]", external, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"only.example.org": true, "a.only.example.org": false, "sub.invalid": false,
		"a.sub.invalid": true, "protected.example.com": true, "a.protected.example.com": true, "unprotected.example.com": false,
		"foo.inner-word.test": true, "re7.invalid": true, "rere7.invalid": false} {
		if s.MatchDomain(name) != want {
			t.Errorf("mismatch %s", name)
		}
	}
	for ip, want := range map[string]bool{"198.51.100.7": true, "198.51.101.0": false, "203.0.113.3": true, "203.0.113.4": false, "2001:db8:5::4": true, "2001:db8:4::4": false} {
		if s.MatchIP(netip.MustParseAddr(ip)) != want {
			t.Errorf("mismatch %s", ip)
		}
	}
	if len(s.Prefixes) != 3 || s.Count != 8 {
		t.Fatalf("items %d %v", s.Count, s.Prefixes)
	}
}
func compressed(content []byte) string {
	var w bytes.Buffer
	w.WriteString("SRS\x03")
	z := zlib.NewWriter(&w)
	z.Write(content)
	z.Close()
	return base64.StdEncoding.EncodeToString(w.Bytes())
}

// Compiled by the bundled sing-box from synthetic documentation prefixes.
const scopedFixture = "U1JTAnjaYmVgYmBkAAMHCENq1apVfKk5BbmJFal6qcmZ+WVc/xkYGBmZS1MK2KBKGZhYjhmnMICIegEFRt4dMDNAACrwHw64GLlNDQwMDKzMTE2NTTENY2Q5zVDIACJASg0tQUqNQBogSkuSkZUeYGBiABH/OZkYdyv85mLitDAxMbCyMDExBbHMrCxMTEEakbQcM05ZACL2/2cABAAA//8cMzRH"

func TestScopedDestinations(t *testing.T) {
	s, err := Parse("test", scopedFixture, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !s.MatchDomain("a.voice.example") || len(s.Prefixes) != 1 || s.Prefixes[0] != "198.51.100.160/27" || len(s.Selectors) != 3 {
		t.Fatalf("incorrect scope: %v %v", s.Prefixes, s.Selectors)
	}
	for _, c := range []struct {
		ip, network string
		port        uint16
		want        bool
	}{
		{"198.51.100.30", "udp", 49999, false},
		{"198.51.100.30", "udp", 50000, true},
		{"198.51.100.30", "udp", 65535, true},
		{"198.51.100.30", "tcp", 50000, false},
		{"198.51.100.30", "udp", 19000, false},
		{"198.51.100.130", "udp", 59999, false},
		{"198.51.100.160", "tcp", 8080, true},
		{"2001:db8:1::1", "udp", 65000, true},
		{"2001:db8:1::1", "tcp", 65000, false},
		{"203.0.113.4", "udp", 18999, false},
		{"203.0.113.4", "udp", 19000, true},
		{"203.0.113.4", "udp", 20000, true},
		{"203.0.113.4", "udp", 20001, false},
		{"203.0.113.4", "udp", 50000, false},
		{"192.0.2.5", "tcp", 443, true},
		{"192.0.2.5", "udp", 443, false},
		{"192.0.2.5", "tcp", 8449, true},
		{"192.0.2.5", "tcp", 8451, false},
	} {
		if s.MatchEndpoint(netip.MustParseAddr(c.ip), c.network, c.port) != c.want {
			t.Error(c)
		}
	}
	if len(s.Selectors[2].Ports) != 2 || s.Selectors[2].Ports[1] != [2]uint16{8440, 8450} {
		t.Error("overlapping port sets must be coalesced")
	}
	if _, err := Parse("test", "U1JTAnjaYmRgZGQuTSlgYmBkAAMHCENq1apVfKk5BbmJFal6qcmZ+WVc/xkAAQAA//+Zwgnz", 1<<20); err == nil || config.Public(err).Code != "unsupported" {
		t.Error("scoped domain cannot be flattened", err)
	}
}

func TestInvalidSelectors(t *testing.T) {
	for _, raw := range [][]byte{
		{1, 0, 1, 1, 3, 'u', 'd', 'p', 255, 0},
		{1, 0, 1, 1, 3, 't', 'c', 'p', 9, 1, 0, 80, 255, 0},
		{1, 0, 9, 2, 0, 80, 255},
		{1, 0, 10, 1, 3, '3', ':', '1', 255, 0},
		{1, 0, 1, 1, 3, 'i', 'c', 'e', 255, 0},
	} {
		if _, err := Parse("srs", compressed(raw), 1<<20); err == nil {
			t.Errorf("invalid rule accepted: %v", raw)
		}
	}
}
func testRaw() []byte {
	fixture, _ := base64.StdEncoding.DecodeString(external)
	z, _ := zlib.NewReader(bytes.NewReader(fixture[4:]))
	data, _ := io.ReadAll(z)
	z.Close()
	return data
}
func TestInvalid(t *testing.T) {
	fixture, _ := base64.StdEncoding.DecodeString(external)
	data := testRaw()
	for i := range fixture {
		if _, err := Parse("srs", base64.StdEncoding.EncodeToString(fixture[:i]), 1<<20); err == nil {
			t.Fatalf("accepted truncated input at %d", i)
		}
	}
	for i, v := range [][]byte{nil, {1, 0, 2, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1}, {1, 1}, {1, 0, 255, 0},
		{1, 0, 3, 1, 1, 97, 255, 1}, {1, 0, 6, 1, 255, 255, 255, 255, 255, 255, 255, 255}, append(data, 1), append([]byte{1, 0, 2, 0, 0}, data[5:]...)} {
		if _, err := Parse("srs", compressed(v), 1<<20); err == nil {
			t.Fatalf("accepted invalid item %d", i)
		}
	}
	if _, err := Parse("srs", compressed(bytes.Repeat([]byte{0}, 1<<20)), 1<<20); config.Public(err).Code != "resource_limit" {
		t.Fatal(err)
	}
	if _, err := Patterns("srs", nil, []string{"(a{500}){2}"}); err == nil {
		t.Fatal("oversized pattern accepted")
	}
}
func FuzzSRS(f *testing.F) {
	f.Add(testRaw())
	b, _ := base64.StdEncoding.DecodeString(scopedFixture)
	z, _ := zlib.NewReader(bytes.NewReader(b[4:]))
	raw, _ := io.ReadAll(z)
	z.Close()
	f.Add(raw)
	f.Add([]byte{1, 0, 2, 0, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		s, err := Parse("srs", compressed(data), 2<<20)
		if err == nil {
			s.MatchDomain("x.example.org")
			s.MatchDomain("only.example.org")
			s.MatchIP(netip.MustParseAddr("198.51.100.7"))
			s.MatchEndpoint(netip.MustParseAddr("198.51.100.7"), "udp", 50001)
		}
	})
}
