// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestJournalRoundTripAndTruncation(t *testing.T) {
	for _, n := range []int{1, 12000} {
		dir := t.TempDir()
		f := File{filepath.Join(dir, "journal")}
		marker := "synthetic-test-data"
		body, _ := json.Marshal(map[string]string{"example": strings.Repeat(marker, n)})
		j := Journal{Active: body, Previous: body, Pending: body, PendingRestart: []string{"mode", "listen"}, Recent: []string{"a"}}
		if err := f.Write(j); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		if n > 1 && len(data) > len(body)/2 {
			t.Fatal("uncompressed journal")
		}
		if runtime.GOOS == "windows" && bytes.Contains(data, []byte(marker)) {
			t.Fatal("unprotected test data")
		}
		if runtime.GOOS != "windows" {
			if s, err := os.Stat(f.Path); err != nil || s.Mode().Perm()&077 != 0 {
				t.Fatal("journal permissions")
			}
		}
		// An invalid candidate and a leftover file before rename cannot replace
		// either the confirmed configuration or the pending revision.
		if err = f.Write(Journal{Active: json.RawMessage(`{"bad":`)}); err == nil {
			t.Fatal("invalid document")
		}
		if err = os.WriteFile(filepath.Join(dir, ".obhod-commit-orphan"), []byte("incomplete"), 0600); err != nil {
			t.Fatal(err)
		}
		recovered, err := f.Read()
		if err != nil || !reflect.DeepEqual(recovered, j) {
			t.Fatalf("round trip failed %v", err)
		}
		for _, end := range []int{0, 1, len(data) / 2, len(data) - 1} {
			if err = os.WriteFile(f.Path, data[:end], 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = f.Read(); err == nil {
				t.Fatalf("accepted %d/%d bytes", end, len(data))
			}
		}
		plain, _ := json.Marshal(j)
		old, err := seal(plain)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(f.Path, old, 0600); err != nil {
			t.Fatal(err)
		}
		if recovered, err = f.Read(); err != nil || !reflect.DeepEqual(j, recovered) {
			t.Fatal("old journal unreadable")
		}
	}
}

func TestStreamedJournal(t *testing.T) {
	raw, _ := json.Marshal(map[string]string{"example": strings.Repeat("a<>&Ж", 12000)})
	for _, j := range []Journal{
		{Active: raw},
		{Active: raw, Pending: raw, PendingRestart: []string{"tun.mode", "listen"}},
		{Active: raw, Previous: raw, Pending: raw, Recent: []string{"one", "two"}, RollbackBase: "one", Discarded: "two"},
	} {
		packed, err := encode(j)
		if err != nil {
			t.Fatal(err)
		}
		data, err := decompress(packed)
		if err != nil {
			t.Fatal(err)
		}
		var got Journal
		if err = json.Unmarshal(data, &got); err != nil || !reflect.DeepEqual(j, got) {
			t.Fatalf("metadata changed: %v", err)
		}
		for _, name := range []string{`"active":`, `"previous":`, `"pending":`} {
			if bytes.Count(data, []byte(name)) > 1 {
				t.Fatal("duplicate journal field", name)
			}
		}
	}
	if _, err := encode(Journal{Active: raw, Previous: json.RawMessage(`{"example":`)}); err == nil {
		t.Fatal("invalid previous document accepted")
	}
}
