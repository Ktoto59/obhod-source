// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStrictStringLists(t *testing.T) {
	for _, item := range []string{"null", "{}", "[null]", "[false]", "[2]", "[{}]", "[[]]", `["ok",null]`, `{"x":true}`, `["a","b",]`} {
		var c Config
		err := Decode([]byte(`{"revoke":`+item+`}`), &c)
		if err == nil || !strings.HasPrefix(Public(err).Path, "$.revoke") {
			t.Fatalf("accepted %s or wrong path %v", item, err)
		}
	}
	for _, item := range []string{"[]", `["one","two"]`, `["quoted\"key","null","a\\b","😀"]`} {
		var c Config
		raw := []byte(`{"revoke":` + item + `}`)
		if err := Decode(raw, &c); err != nil {
			t.Fatal(err)
		}
		if v, _ := json.Marshal(c.Revoke); string(v) != item {
			t.Fatal("roundtrip")
		}
	}
}
