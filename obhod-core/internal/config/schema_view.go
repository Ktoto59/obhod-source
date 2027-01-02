// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"bytes"
	"encoding/json"
)

const maxStrings = 200000

// checkJSON validates the schema, duplicate fields, types, nulls and array
// limits. json.Decoder.Decode otherwise copies each large array repeatedly
// while growing its internal buffer. Only for a syntax-checked array of
// unescaped strings can that first pass use a single string to check its
// element type. The actual decode always uses the original bytes.
//
// Leave mixed arrays, escaped strings, excess counts and malformed inputs
// untouched for the full decoder and its precise path diagnostics.
func schemaView(data []byte) []byte {
	if len(data) < 32<<10 || bytes.IndexByte(data, '\\') >= 0 || !json.Valid(data) {
		return data
	}
	var view []byte
	start := 0
	for i := 0; i < len(data); {
		switch data[i] {
		case '"':
			// json.Valid + no escapes ensures a matching quote. Never interpret
			// punctuation inside a value or a key as an array delimiter.
			i += 2 + bytes.IndexByte(data[i+1:], '"')
		case '[':
			end, n := plainArray(data, i+1)
			if n > maxStrings {
				return data
			}
			if n > 0 && end-i >= 8192 {
				view = append(view, data[start:i]...)
				view = append(view, '[', '"', '"', ']')
				start = end
			}
			i = end
		default:
			i++
		}
	}
	if view == nil {
		return data
	}
	return append(view, data[start:]...)
}

// The caller has already established syntactic validity. Stop before an
// inner array or object, so its own keys and structure are still inspected.
func plainArray(data []byte, i int) (end, count int) {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\r', '\n', ',':
			i++
		case '"':
			i += 2 + bytes.IndexByte(data[i+1:], '"')
			count++
		case ']':
			return i + 1, count
		default:
			return i, 0
		}
	}
	return i, 0
}
