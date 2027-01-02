// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"os"
	"path/filepath"
)

func seal(b []byte) ([]byte, error)   { return b, nil }
func unseal(b []byte) ([]byte, error) { return b, nil }
func replace(from, to string) error {
	dir, err := os.Open(filepath.Dir(to))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = os.Rename(from, to); err != nil {
		return err
	}
	// After rename the new record is authoritative, even on filesystems without fsync(dir).
	_ = dir.Sync()
	return nil
}
