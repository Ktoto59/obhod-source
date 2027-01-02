// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRepeatedJournalSections(t *testing.T) {
	tail := `,"lists":[{"domains":["` + strings.Repeat("test-name", 20000) + `"]}]}`
	build := func(prefix string) json.RawMessage {
		return json.RawMessage(`{"revision":"` + prefix + `"` + tail)
	}
	other := json.RawMessage(`{"revision":"p","lists":[]}`)
	for _, j := range []Journal{
		{Active: build("a"), Previous: build("older")},
		{Active: build("b"), Previous: other, Pending: build("later"), PendingRestart: []string{"listen"}},
		{Active: build("c"), Previous: build("prev"), Pending: build("staged"), Recent: []string{"id1"}},
	} {
		if !bytes.Equal(sharedTail(j), []byte(tail)) {
			t.Fatal("expected shared bytes")
		}
		buf, err := encode(j)
		if err != nil {
			t.Fatal(err)
		}
		// Use the unchanged reader, including its uncompressed size limit.
		raw, err := decompress(buf)
		var got Journal
		if err != nil || json.Unmarshal(raw, &got) != nil || !reflect.DeepEqual(got, j) {
			t.Fatal("round trip lost metadata or list content", err)
		}
		file := File{Path: filepath.Join(t.TempDir(), "private")}
		if err = file.Write(j); err != nil {
			t.Fatal(err)
		}
		if got, err = file.Read(); err != nil || !reflect.DeepEqual(got, j) {
			t.Fatal("file mismatch", err)
		}
		bad := j
		bad.Previous = append([]byte(`{"broken":`), tail...)
		if err = file.Write(bad); err == nil {
			t.Fatal("invalid prefix with matching tail was accepted")
		}
		if got, err = file.Read(); err != nil || !reflect.DeepEqual(got, j) {
			t.Fatal("invalid write replaced journal")
		}
		stream := bytes.NewReader(buf)
		members := 0
		for stream.Len() > 0 {
			reader, err := gzip.NewReader(stream)
			if err != nil {
				t.Fatal(err)
			}
			reader.Multistream(false)
			if _, err = io.Copy(io.Discard, reader); err != nil {
				t.Fatal(err)
			}
			if err = reader.Close(); err != nil {
				t.Fatal(err)
			}
			members++
			end := len(buf) - stream.Len()
			// The payload checksum of each individual member must matter.
			altered := bytes.Clone(buf)
			altered[end-8] ^= 1
			if _, err = decompress(altered); err == nil {
				t.Fatal("corrupt member accepted")
			}
			if stream.Len() == 0 {
				break
			}
			partial, err := seal(buf[:end])
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(file.Path, partial, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = file.Read(); err == nil {
				t.Fatal("partial journal accepted at member boundary")
			}
		}
		if members < 5 {
			t.Fatalf("only %d members", members)
		}
	}
	if sharedTail(Journal{Active: build("a"), Previous: other}) != nil {
		t.Fatal("shared tail inferred from only one revision")
	}
}

func FuzzObjectPrefix(f *testing.F) {
	f.Add(`{"id":1`, `{"id":2`, `,"lists":[{}]}`)
	f.Add(`{"id":1`, "{\"id\":2\v", `,"lists":[{}]}`)
	f.Add(`{"id":{"x":false}`, `{"id":[{},9]`, `,"lists":[{}],"v":null}`)
	f.Add(`{"id":1`, "{\r\t ", `,"lists":[{}]}`)
	f.Fuzz(func(t *testing.T, a, b, tail string) {
		if !strings.HasPrefix(tail, ",") {
			return
		}
		if objectPrefix([]byte(a)) && objectPrefix([]byte(b)) && json.Valid([]byte(a+tail)) && !json.Valid([]byte(b+tail)) {
			t.Fatal("accepted a different JSON state at the shared boundary")
		}
	})
}

func TestSharedBoundary(t *testing.T) {
	tail := `,"lists":[{"name":"` + strings.Repeat("d", 130<<10) + `"}]}`
	for _, prefix := range []string{
		`{`, "{\t ", `[]`, `{"a":0,`, `{"a":null`, `{"a": 5.2e0`, `{"nested":{"x":1}`, `{"list":[1,2]`,
		"{\"x\":1\v", "\u00a0{\"x\":2", "{\"x\":2\r\t", `{"x":"quoted \"["`, strings.Repeat(" ", 70000) + `{"x":1`,
	} {
		j := Journal{Active: json.RawMessage(`{"ok":true` + tail), Previous: json.RawMessage(prefix + tail)}
		_, err := encode(j)
		if (err == nil) != json.Valid(j.Previous) {
			t.Fatalf("prefix len=%d, expected validity %t", len(prefix), json.Valid(j.Previous))
		}
	}
}
