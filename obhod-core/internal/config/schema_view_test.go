// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestSchemaView(t *testing.T) {
	const value = `"[]:,}[]😀"`
	items := strings.Repeat(value+",\n", 4096) + value
	base := `{"revoke":[` + items + `]}`
	if got := string(schemaView([]byte(base))); got != `{"revoke":[""]}` {
		t.Fatal("large string array retained")
	}
	var c Config
	if err := Decode([]byte(base), &c); err != nil || len(c.Revoke) != 4097 || c.Revoke[200] != "[]:,}[]😀" {
		t.Fatal("lost value", err)
	}
	for _, suffix := range []string{`,null]}`, `,false]}`, `,1]}`, `,{}]}`, `,["abc"]]}`, `,]}`, `],"revoke":[]}`, `],"Revoke":[]}`, `],"unsupported":[]}`} {
		if err := Decode([]byte(`{"revoke":[`+items+suffix), new(Config)); err == nil {
			t.Fatal("accepted invalid suffix", suffix)
		}
	}
	tooMany := []byte(`{"revoke":[` + strings.Repeat(`"",`, maxStrings) + `""]}`)
	if err := Decode(tooMany, new(Config)); err == nil || Public(err).Code != "resource_limit" {
		t.Fatal("array not bounded", err)
	}
	nested := []byte(`{"groups":[{"members":[` + items + `]},{"members":[` + items + `]}]}`)
	if err := Decode(nested, &c); err != nil || len(c.Groups) != 2 || len(c.Groups[1].Members) != 4097 {
		t.Fatal("nested arrays", err)
	}
	escaped := []byte(`{"revoke":[` + items + `,"quote\""]}`)
	if !bytes.Equal(schemaView(escaped), escaped) || Decode(escaped, new(Config)) != nil {
		t.Fatal("escaped values")
	}
}

func FuzzSchemaView(f *testing.F) {
	f.Add([]byte(`"ok"`))
	f.Add([]byte(`null`))
	f.Add([]byte(`"x"],"revOke":["key"`))
	f.Fuzz(func(t *testing.T, item []byte) {
		if len(item) > 65536 {
			return
		}
		raw := []byte(`{"revoke":[` + strings.Repeat(`"a:[b][c]",`, 3200) + string(item) + `]}`)
		full := json.NewDecoder(bytes.NewReader(raw))
		view := json.NewDecoder(bytes.NewReader(schemaView(raw)))
		full.UseNumber()
		view.UseNumber()
		orig := checkJSON(full, reflect.TypeFor[Config](), "$")
		other := checkJSON(view, reflect.TypeFor[Config](), "$")
		if (orig == nil) != (other == nil) {
			t.Fatal("schema check differs")
		}
		if orig != nil && (Public(orig).Path != Public(other).Path || Public(orig).Code != Public(other).Code) {
			t.Fatal("different diagnostics")
		}
	})
}
