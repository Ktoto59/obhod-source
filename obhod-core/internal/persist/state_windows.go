// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"bytes"
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func dpapi(b []byte, encrypt bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty state")
	}
	src := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var dst windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	} else {
		err = windows.CryptUnprotectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(dst.Data)))
	return bytes.Clone(unsafe.Slice(dst.Data, dst.Size)), nil
}
func seal(b []byte) ([]byte, error)   { return dpapi(b, true) }
func unseal(b []byte) ([]byte, error) { return dpapi(b, false) }
func replace(from, to string) error {
	a, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	b, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	// MoveFileEx can deny replacing an open destination even if the reader
	// allows FILE_SHARE_DELETE. Retry the same synced file, never unlink the
	// committed version. A persistent denial must still reach the caller.
	for attempt := 0; ; attempt++ {
		err = windows.MoveFileEx(a, b, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if attempt == 6 || (err != windows.ERROR_ACCESS_DENIED &&
			err != windows.ERROR_SHARING_VIOLATION && err != windows.ERROR_LOCK_VIOLATION) {
			return err
		}
		time.Sleep((5 * time.Millisecond) << attempt)
	}
}
