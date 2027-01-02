// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReplaceDuringRead(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "committed.json")
	if err := Atomic(name, []byte("one")); err != nil {
		t.Fatal(err)
	}
	// A concurrent reader may temporarily deny FILE_SHARE_DELETE.
	reader, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		time.Sleep(70 * time.Millisecond)
		done <- reader.Close()
	}()
	err = Atomic(name, []byte("two"))
	if closeErr := <-done; closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	verifyPublished(t, dir, name, "two")

	reader, err = os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err = Atomic(name, []byte("three")); err == nil {
		t.Fatal("replaced file despite lasting denial")
	}
	verifyPublished(t, dir, name, "two")
}

func verifyPublished(t *testing.T, dir, name, expected string) {
	t.Helper()
	got, err := os.ReadFile(name)
	if err != nil || string(got) != expected {
		t.Fatalf("published %q, err %v", got, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != filepath.Base(name) {
		t.Fatal("staging file left behind", files, err)
	}
}
