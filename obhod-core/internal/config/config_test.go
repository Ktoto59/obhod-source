// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLimitsBeforeMaterialization(t *testing.T) {
	for _, tc := range []struct {
		field string
		n     int
	}{{"nodes", 500}, {"groups", 64}, {"rules", 4096}, {"lists", 256}} {
		var c Config
		doc := []byte(`{"` + tc.field + `":[` + strings.Repeat("{},", tc.n) + `{}]}`)
		err := Decode(doc, &c)
		if err == nil || Public(err).Code != "resource_limit" || Public(err).Path != "$."+tc.field ||
			c.Nodes != nil || c.Groups != nil || c.Rules != nil || c.Lists != nil {
			t.Fatalf("early limit for %s: %v", tc.field, err)
		}
	}
}

func TestStrict(t *testing.T) {
	for _, s := range []string{`{"schema":1,"schema":1}`, `{"Schema":1}`, `{"nodes":[null]}`, `{"nodes":[{"port":65536}]}`, `{"nodes":[{"invalid":true}]}`, `{}{}`, `{"listen":123}`, `{"revision":null}`, `{"schema":true}`} {
		if err := Decode([]byte(s), new(Config)); err == nil {
			t.Error(s)
		}
	}
}
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"schema":1,"revision":"r","listen":"127.0.0.1:1080","final":"block"}`))
	f.Add([]byte{0, 255})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if c, err := Parse(raw); err == nil {
			b, _ := json.Marshal(c)
			if _, err = Parse(b); err != nil {
				t.Error(err)
			}
		}
	})
}
