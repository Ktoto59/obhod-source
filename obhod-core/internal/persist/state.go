// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

// A single atomic record is the commit marker. Unreferenced staging files are
// never read during recovery. The previous body includes materialized lists.
type Journal struct {
	Active         json.RawMessage `json:"active"`
	Previous       json.RawMessage `json:"previous,omitempty"`
	Pending        json.RawMessage `json:"pending,omitempty"`
	PendingRestart []string        `json:"pendingRestart,omitempty"`
	Recent         []string        `json:"recent,omitempty"`
	RollbackBase   string          `json:"rollbackBase,omitempty"`
	Discarded      string          `json:"discarded,omitempty"`
}
type File struct{ Path string }

// The engine writes sizable list arrays last. When two revisions have an
// identical long tail, encode that tail once as an independent gzip member.
// This is strictly a byte comparison, independent of syntax validation.
// A different key order just misses the shortcut.
func sharedTail(j Journal) []byte {
	const threshold = 128 << 10
	if len(j.Active) < threshold || max(len(j.Previous), len(j.Pending)) < threshold {
		return nil
	}
	i := bytes.Index(j.Active, []byte(`,"lists":[{`))
	if i < 0 || len(j.Active)-i < threshold {
		return nil
	}
	tail := j.Active[i:]
	if bytes.HasSuffix(j.Previous, tail) || bytes.HasSuffix(j.Pending, tail) {
		return tail
	}
	return nil
}

// A complete, nonempty object missing only its final brace leaves the JSON
// scanner at depth one, after a value. If the first document passed full
// validation and two such prefixes have a byte-identical tail starting with
// a comma, the tail has identical syntax and nesting depth in both. Limit
// temporary storage and fall back to full validation for every other shape.
func objectPrefix(raw []byte) bool {
	raw = bytes.Trim(raw, " \t\r\n")
	if len(raw) < 2 || raw[0] != '{' || len(raw) > 64<<10 {
		return false
	}
	check := make([]byte, len(raw)+1)
	copy(check, raw)
	check[len(raw)] = '}'
	return json.Valid(check)
}

// Small saves keep their original JSON representation. The JSON encoder
// builds an entire record in memory even when given an io.Writer. For
// large lists stream already serialized documents individually to gzip
// before DPAPI and disk IO. Both forms remain readable on both platforms.
func encode(j Journal) ([]byte, error) {
	if len(j.Active)+len(j.Previous)+len(j.Pending) < 32<<10 {
		return json.Marshal(j)
	}
	// Shadow just the three large fields. New metadata added to Journal
	// participates automatically, with exactly the usual JSON field tags.
	meta, err := json.Marshal(struct {
		Journal
		Active   json.RawMessage `json:"active,omitempty"`
		Previous json.RawMessage `json:"previous,omitempty"`
		Pending  json.RawMessage `json:"pending,omitempty"`
	}{Journal: j})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if _, err = gz.Write(meta[:len(meta)-1]); err != nil {
		return nil, err
	}
	comma := len(meta) > 2
	tail := sharedTail(j)
	var compressed []byte
	validatedTail := false
	for _, doc := range []struct {
		name string
		raw  json.RawMessage
	}{
		{`"active":`, j.Active}, {`"previous":`, j.Previous}, {`"pending":`, j.Pending},
	} {
		if len(doc.raw) == 0 {
			continue
		}
		name := doc.name
		if comma {
			name = "," + name
		}
		if _, err = gz.Write([]byte(name)); err != nil {
			return nil, err
		}
		raw := doc.raw
		shared := len(tail) > 0 && bytes.HasSuffix(raw, tail)
		if shared {
			raw = raw[:len(raw)-len(tail)]
		}
		prefix := shared && objectPrefix(raw)
		if !(prefix && validatedTail) && !json.Valid(doc.raw) {
			return nil, errors.New("invalid state document")
		}
		if prefix {
			validatedTail = true
		}
		if _, err = gz.Write(raw); err != nil {
			return nil, err
		}
		if shared {
			// 0.1.2 reads all members with gzip.NewReader. Concatenating
			// their uncompressed data produces the very same journal.
			if err = gz.Close(); err != nil {
				return nil, err
			}
			if compressed == nil {
				start := out.Len()
				gz.Reset(&out)
				if _, err = gz.Write(tail); err != nil {
					return nil, err
				}
				if err = gz.Close(); err != nil {
					return nil, err
				}
				compressed = out.Bytes()[start:]
			} else {
				out.Write(compressed)
			}
			gz.Reset(&out)
		}
		comma = true
	}
	if _, err = gz.Write([]byte("}\n")); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decompress(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		return data, nil
	}
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return config.Read(r, 4*config.MaxDocument)
}

func (f File) Read() (Journal, error) {
	var j Journal
	if f.Path == "" {
		return j, nil
	}
	if _, err := os.Lstat(f.Path); errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	b, err := config.ReadFile(f.Path, 4*config.MaxDocument+65536)
	if err != nil {
		return j, err
	}
	raw, err := unseal(b)
	if err == nil {
		raw, err = decompress(raw)
	}
	if err != nil || json.Unmarshal(raw, &j) != nil || len(j.Active) == 0 || j.Active[0] != '{' {
		return Journal{}, errors.New("invalid state")
	}
	return j, nil
}
func (f File) Write(j Journal) error {
	w, err := f.Writer()
	if err != nil {
		return err
	}
	defer w.Close()
	return w.Write(j)
}

func (w *Writer) Write(j Journal) error {
	if w.Path == "" {
		return nil
	}
	for i, raw := range []json.RawMessage{j.Active, j.Previous, j.Pending} {
		if i > 0 && len(raw) == 0 {
			continue
		}
		obj := bytes.TrimSpace(raw)
		if len(obj) == 0 || obj[0] != '{' || len(raw) > config.MaxDocument {
			return errors.New("invalid committed state")
		}
	}
	data, err := encode(j)
	if err != nil {
		return err
	}
	data, err = seal(data)
	if err != nil {
		return err
	}
	return w.commit(data)
}

func Atomic(name string, data []byte) error {
	w, err := (File{Path: name}).Writer()
	if err != nil {
		return err
	}
	defer w.Close()
	return w.commit(data)
}

func (w *Writer) commit(data []byte) (result error) {
	if w.lock == nil {
		return errOwner
	}
	if err := w.discardUnpublished(); err != nil {
		return err
	}
	if w.stage == "" {
		if err := w.reserveStage(); err != nil {
			return err
		}
	}
	name := w.Path
	tmp, err := os.OpenFile(w.stage, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	info, err := tmp.Stat()
	if err != nil {
		tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	defer func() {
		if result != nil {
			w.unpublished = info
			_ = w.discardUnpublished()
		}
	}()
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return replace(tmp.Name(), name)
}
