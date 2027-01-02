// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWriterRetainsTicketAcrossReader(t *testing.T) {
	file := File{Path: filepath.Join(t.TempDir(), "active.state")}
	open := func() *Writer {
		t.Helper()
		w, err := file.Writer()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(w.Close)
		return w
	}
	create := open()
	ticket := create.lock.Name()
	create.Close()
	if err := os.WriteFile(ticket, nil, 0600); err != nil {
		t.Fatal(err)
	}
	// A reader allows writing but withholds FILE_SHARE_DELETE. Requiring
	// DELETE in this case would break a previously valid startup.
	func() {
		name, err := windows.UTF16PtrFromString(ticket)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		w := open()
		if err := w.Write(Journal{Active: json.RawMessage(`{"id":"a"}`)}); err != nil {
			t.Fatal(err)
		}
		if again, err := file.Writer(); err == nil {
			again.Close()
			t.Fatal("second writer acquired a live journal")
		}
		w.Close()
	}()
	if st, err := os.Stat(ticket); err != nil || st.Size() != int64(ticketSize) {
		t.Fatal("lost ticket", err)
	}
	resumed := open()
	j, err := resumed.Read()
	if err != nil || string(j.Active) != `{"id":"a"}` || resumed.stage == "" {
		t.Fatal("cannot recover the journal or ticket", err)
	}
	resumed.Close()
	if _, err := os.Stat(ticket); !os.IsNotExist(err) {
		t.Fatal("ticket outlived last clean shutdown", err)
	}
}
