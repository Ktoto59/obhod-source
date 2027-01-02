// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

func TestBatchScratchIsolation(t *testing.T) {
	dir := t.TempDir()
	c := fixture()
	names := []string{"first.test", "two.test", "longer-than-the-rest.test", "d.test"}
	write := func(path, value string, extra int) string {
		t.Helper()
		data := []byte(fmt.Sprintf(`{"version":3,"rules":[{"domain":["%s"]}]}`, value) + strings.Repeat(" ", extra))
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(data))
	}
	for i, name := range names {
		id := fmt.Sprintf("l%d", i)
		path := filepath.Join(dir, id)
		hash := write(path, name, []int{10000, 0, 20000, 0}[i])
		if i%2 == 0 {
			hash = ""
		}
		c.Lists = append(c.Lists, config.List{ID: id, Path: path, SHA256: hash, Format: "source"})
	}
	e, db := start(t, c)
	check := func(expected []string) {
		t.Helper()
		for i, name := range expected {
			l := e.Config().Lists[i]
			if len(l.Exact) != 1 || l.Exact[0] != name || l.Path != "" {
				t.Fatalf("list %d after reuse: %+v", i, l)
			}
		}
	}
	check(names)
	c.Base, c.Revision = "a", "b"
	write(c.Lists[0].Path, "replacement.test", 0)
	write(c.Lists[3].Path, "u.test", 0)
	if r := e.Change("apply", wire(c), "", ""); r.Error == nil || r.Active != "a" || db.count != 1 {
		t.Fatal("accepted altered final file", r)
	}
	check(names)
	c.Lists[3].SHA256 = write(c.Lists[3].Path, "u.test", 0)
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
		t.Fatal(r)
	}
	check([]string{"replacement.test", names[1], names[2], "u.test"})
	if err := os.Remove(c.Lists[0].Path); err != nil {
		t.Fatal(err)
	}
	if r := e.Change("rollback", nil, "b", "back"); r.Result != "applied" {
		t.Fatal(r)
	}
	check(names)
}
