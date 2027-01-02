// SPDX-License-Identifier: GPL-3.0-or-later
package anysession

import (
	"github.com/anytls/sing-anytls/util"
	"strconv"
	"strings"
)

// A peer-supplied scheme is used by subsequent streams. Bound all sizes
// before handing it to the upstream parser, including on 32-bit machines.
func validPadding(data []byte) bool {
	if len(data) > 4096 {
		return false
	}
	entries := util.StringMapFromBytes(data)
	for key, raw := range entries {
		if key == "stop" {
			n, err := strconv.ParseUint(raw, 10, 32)
			if err != nil || n > 1024 {
				return false
			}
			continue
		}
		if _, err := strconv.ParseUint(key, 10, 16); err != nil {
			return false
		}
		parts := strings.Split(raw, ",")
		if len(parts) > 32 {
			return false
		}
		for _, r := range parts {
			if r == "c" {
				continue
			}
			low, high, ok := strings.Cut(r, "-")
			if !ok {
				return false
			}
			for _, s := range []string{low, high} {
				n, err := strconv.ParseUint(s, 10, 16)
				if err != nil || n > 4096 || (key == "0" && n > 1024) {
					return false
				}
			}
		}
	}
	return entries["stop"] != ""
}
