// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOneJournalWriter(t *testing.T) {
	dir := t.TempDir()
	file := File{Path: filepath.Join(dir, "active.state")}
	open := func(f File) *Writer {
		t.Helper()
		w, err := f.Writer()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(w.Close)
		return w
	}
	w := open(file)
	active := Journal{Active: json.RawMessage(`{"id":"a"}`)}
	if err := w.Write(active); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.stage, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	try := func(f File) {
		if another, err := f.Writer(); err == nil {
			another.Close()
			t.Fatal("second writer acquired journal")
		}
		if got, err := os.ReadFile(w.stage); err != nil || string(got) != "partial" {
			t.Fatal("live staging was removed", err)
		}
	}
	try(file)
	if runtime.GOOS == "windows" {
		try(File{Path: filepath.Join(dir, "ACTIVE.STATE")})
	}
	if j, err := file.Read(); err != nil || !bytes.Equal(j.Active, active.Active) {
		t.Fatal("reader failed", err)
	}
	other := open(File{Path: filepath.Join(dir, "other.state")})
	if err := other.Write(active); err != nil {
		t.Fatal(err)
	}
	other.Close()
	try(file)
	// Simulate a hard stop. The durable record and the ownership ticket
	// survive, but no running process holds the kernel lock.
	if err := w.lock.Close(); err != nil {
		t.Fatal(err)
	}
	w.lock = nil
	if err := w.Write(active); err == nil {
		t.Fatal("write after close")
	}
	stale := w.stage
	resumed := open(file)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("orphan not reclaimed", err)
	}
	if j, err := resumed.Read(); err != nil || !bytes.Equal(j.Active, active.Active) {
		t.Fatal("damaged active", err)
	}
	resumed.Close()
	resumed.Close()
	if names, err := os.ReadDir(dir); err != nil || len(names) != 2 {
		t.Fatal(names, err)
	}
}

func TestWriterForeignEntry(t *testing.T) {
	dir := t.TempDir()
	f := File{Path: filepath.Join(dir, "foo")}
	w, err := f.Writer()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.commit([]byte("confirmed")); err != nil {
		t.Fatal(err)
	}
	path, stage := w.lock.Name(), w.stage
	w.Close()
	marker := []byte("foreign metadata, not owned")
	if err = os.WriteFile(path, marker, 0600); err != nil {
		t.Fatal(err)
	}
	if w, err = f.Writer(); err == nil {
		w.Close()
		t.Fatal("invalid writer record accepted")
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, marker) {
		t.Fatal("modified foreign lock", err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(stage, marker, 0600); err != nil {
		t.Fatal(err)
	}
	w, err = f.Writer()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if data, err := os.ReadFile(stage); err != nil || !bytes.Equal(data, marker) {
		t.Fatal("unrelated file removed", err)
	}
}

func TestPartialTicket(t *testing.T) {
	dir := t.TempDir()
	f := File{Path: filepath.Join(dir, "one")}
	first, err := f.Writer()
	if err != nil {
		t.Fatal(err)
	}
	path := first.lock.Name()
	if st, err := first.lock.Stat(); err != nil || st.Size() != 0 {
		t.Fatal("wrote ticket on read", err)
	}
	first.Close()
	for n := 0; n < ticketSize; n++ {
		data := append([]byte(ticketMark), make([]byte, 16)...)
		if err = os.WriteFile(path, data[:n], 0600); err != nil {
			t.Fatal(err)
		}
		if err = Atomic(f.Path, []byte("complete")); err != nil {
			t.Fatal(n, err)
		}
		got, err := os.ReadFile(f.Path)
		if err != nil || string(got) != "complete" {
			t.Fatal(n, err)
		}
	}
}

func TestRetryUnpublished(t *testing.T) {
	for _, what := range []string{"ours", "missing", "replaced"} {
		t.Run(what, func(t *testing.T) {
			dir := t.TempDir()
			w, err := (File{Path: filepath.Join(dir, "state")}).Writer()
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			if err := w.commit([]byte("active")); err != nil {
				t.Fatal(err)
			}
			stage, err := os.OpenFile(w.stage, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			w.unpublished, err = stage.Stat()
			if stage.Close() != nil || err != nil {
				t.Fatal("stage identity", err)
			}
			prior := filepath.Join(dir, "aside")
			if what != "ours" {
				if err := os.Rename(w.stage, prior); err != nil {
					t.Fatal(err)
				}
			}
			if what == "replaced" {
				foreign := w.stage
				if err := os.WriteFile(foreign, []byte("other"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := w.commit([]byte("refused")); err != errOwner {
					t.Fatal("unexpected retry", err)
				}
				for path, want := range map[string]string{foreign: "other", w.Path: "active"} {
					if got, err := os.ReadFile(path); err != nil || string(got) != want {
						t.Fatal(path, err)
					}
				}
				w.Close()
				w, err = w.File.Writer()
				if err != nil {
					t.Fatal(err)
				}
				defer w.Close()
				if got, err := os.ReadFile(foreign); err != nil || string(got) != "other" {
					t.Fatal("recovered a foreign file", err)
				}
			}
			if err := w.commit([]byte("new")); err != nil || w.unpublished != nil {
				t.Fatal("retry", err)
			}
			if got, err := os.ReadFile(w.Path); err != nil || string(got) != "new" {
				t.Fatal("wrong record", err)
			}
		})
	}
}
