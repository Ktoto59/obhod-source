// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// A process must hold the journal lease before reading its initial revision
// or reclaiming its scratch space. The IPC endpoint can change on restart.
// CLI readers never acquire a lease and never perform recovery.
type Writer struct {
	File
	lock        *os.File
	stage       string
	unpublished os.FileInfo
}

const ticketMark = "obhod-write-v1\x00"
const ticketSize = len(ticketMark) + 16

var errOwner = errors.New("journal writer is busy or cannot be verified")

func (f File) Writer() (*Writer, error) {
	w := &Writer{File: f}
	if f.Path == "" {
		return w, nil
	}
	dir := filepath.Dir(f.Path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	tag := sha256.Sum256([]byte(journalKey(filepath.Base(f.Path))))
	key := hex.EncodeToString(tag[:16])
	path := filepath.Join(dir, ".obhod-writer-"+key)
	lock, err := lockFile(path)
	if err != nil {
		return nil, err
	}
	w.lock = lock
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || !samePath(info, path) {
		return nil, errOwner
	}

	// Read only our small ownership record. A crash while writing the
	// ticket cannot have created a candidate yet. Accept its prefix.
	if info.Size() < 0 || info.Size() > int64(ticketSize) {
		return nil, errOwner
	}
	var buf [ticketSize]byte
	if _, err = lock.ReadAt(buf[:info.Size()], 0); err != nil {
		return nil, err
	}
	prefix := min(int(info.Size()), len(ticketMark))
	if !bytes.Equal(buf[:prefix], []byte(ticketMark[:prefix])) {
		return nil, errOwner
	}
	if info.Size() == int64(ticketSize) {
		w.stage = w.stageName(buf[len(ticketMark):])
		if old, err := os.Lstat(w.stage); err == nil {
			if !old.Mode().IsRegular() || os.Remove(w.stage) != nil {
				return nil, errOwner
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	ok = true
	return w, nil
}

func samePath(info os.FileInfo, path string) bool {
	actual, err := os.Lstat(path)
	return err == nil && actual.Mode().IsRegular() && os.SameFile(info, actual)
}

func (w *Writer) stageName(ticket []byte) string {
	key := strings.TrimPrefix(filepath.Base(w.lock.Name()), ".obhod-writer-")
	return filepath.Join(filepath.Dir(w.Path), ".obhod-commit-"+key+"-"+hex.EncodeToString(ticket))
}

// Publish the staging name before its first use. No data write on a normal
// restart that only reads the journal. Reuse the ticket for subsequent saves.
func (w *Writer) reserveStage() error {
	var buf [ticketSize]byte
	copy(buf[:], ticketMark)
	ticket := buf[len(ticketMark):]
	if _, err := rand.Read(ticket); err != nil {
		return err
	}
	if _, err := w.lock.WriteAt(buf[:], 0); err != nil {
		return err
	}
	if err := w.lock.Sync(); err != nil {
		return err
	}
	w.stage = w.stageName(ticket)
	return nil
}

// A reader may prevent both replacement and cleanup. Keep the identity
// obtained from the open handle until a later save can retire our file.
// Never open a leftover by name for writing or remove a substitute.
func (w *Writer) discardUnpublished() error {
	if w.unpublished == nil {
		return nil
	}
	st, err := os.Lstat(w.stage)
	if err == nil {
		if !st.Mode().IsRegular() {
			return w.disownStage()
		}
		// On Windows an Lstat result may still need a handle to obtain the
		// file ID. Distinguish a denied open from a confirmed different ID.
		f, openErr := os.Open(w.stage)
		if openErr != nil {
			return openErr
		}
		current, statErr := f.Stat()
		f.Close()
		if statErr != nil {
			return statErr
		}
		if !os.SameFile(current, w.unpublished) {
			return w.disownStage()
		}
		if !samePath(current, w.stage) {
			return errOwner
		}
		err = os.Remove(w.stage)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	w.unpublished = nil
	return nil
}

// Retire the old name as well as refusing this save. Otherwise the next
// writer would still have a recovery ticket for a known foreign entry.
func (w *Writer) disownStage() error {
	if err := w.lock.Truncate(0); err != nil {
		return err
	}
	if err := w.lock.Sync(); err != nil {
		return err
	}
	w.unpublished = nil
	w.stage = ""
	return errOwner
}

// The caller stops all writes before releasing ownership. If removal of an
// unpublished candidate failed, retain its ticket for the next recovery.
func (w *Writer) Close() {
	if w.lock == nil {
		return
	}
	_ = w.discardUnpublished()
	lock := w.lock
	w.lock = nil
	if _, err := os.Lstat(w.stage); w.stage == "" || errors.Is(err, os.ErrNotExist) {
		releaseFile(lock)
	} else {
		lock.Close()
	}
}
