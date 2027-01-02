// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"bytes"
	"encoding/json"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

// Include IDs, ordering and every materialized entry. A source file has
// already been read and checked before its normalized digest can be reused.
func sameIndexes(a, b []config.List) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].IndexDigest == ([32]byte{}) || a[i].IndexDigest != b[i].IndexDigest {
			return false
		}
	}
	return true
}

func sizableLists(lists []config.List) bool {
	size := 0
	for i := range lists {
		l := &lists[i]
		size += len(l.SRS) + 16*(len(l.Domains)+len(l.Exact)+len(l.CIDRs))
		if size >= 32<<10 {
			return true
		}
	}
	return false
}

// document runs once on a prepared, unpublished snapshot. The serialized
// list array is part of the JSON document, never an additional cache copy.
// Recovery and rollback still need only the complete, atomic journal.
func (s *snapshot) document(prev *snapshot, preview bool) ([]byte, error) {
	lists := s.cfg.Lists
	if !sizableLists(lists) {
		return body(s.cfg)
	}
	var reuse []byte
	if prev != nil && len(prev.listJSON) > 0 && sameIndexes(lists, prev.cfg.Lists) {
		reuse = prev.listJSON
	}
	if preview && len(reuse) == 0 {
		return body(s.cfg)
	}
	meta := *s.cfg
	meta.Lists = nil
	prefix, err := json.Marshal(&meta)
	const field = `,"lists":`
	tooLarge := func() error {
		return config.Fail("resource_limit", "$", "materialized configuration too large")
	}
	// The outer closing brace is replaced below. A plan using an already
	// encoded array needs the exact byte budget but no second document.
	size := len(prefix) + len(field) + len(reuse)
	if err != nil || size > config.MaxDocument {
		return nil, tooLarge()
	}
	if preview {
		return nil, nil
	}
	var doc bytes.Buffer
	doc.Grow(size)
	doc.Write(prefix[:len(prefix)-1])
	doc.WriteString(field)
	start := doc.Len()
	if len(reuse) != 0 {
		doc.Write(reuse)
		doc.WriteByte('}')
	} else {
		if err := json.NewEncoder(&doc).Encode(lists); err != nil || doc.Len() > config.MaxDocument {
			return nil, tooLarge()
		}
		// Encode terminates its one complete JSON value with a newline.
		doc.Bytes()[doc.Len()-1] = '}'
	}
	b := doc.Bytes()
	s.listJSON = b[start : len(b)-1 : len(b)-1]
	return b, nil
}
