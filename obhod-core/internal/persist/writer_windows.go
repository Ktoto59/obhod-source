// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func journalKey(base string) string { return strings.ToUpper(strings.TrimRight(base, ". ")) }

func lockFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Deny a second writer or deletion until this handle closes. The read
	// share allows Stat to check the identity of the named file.
	open := func(access uint32) (windows.Handle, error) {
		return windows.CreateFile(p, access, windows.FILE_SHARE_READ,
			nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	}
	const write = windows.GENERIC_READ | windows.GENERIC_WRITE
	h, err := open(write | windows.DELETE)
	if err == windows.ERROR_ACCESS_DENIED || err == windows.ERROR_SHARING_VIOLATION {
		// A reader or ACL can prohibit deletion without prohibiting a writer.
		// In that case keep the ticket. The sharing mode is still exclusive
		// against writes and deletion by anyone else.
		h, err = open(write)
	}
	if err != nil {
		return nil, err
	}
	var st windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &st) != nil || st.NumberOfLinks != 1 ||
		st.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		windows.CloseHandle(h)
		return nil, errOwner
	}
	return os.NewFile(uintptr(h), path), nil
}

func releaseFile(lock *os.File) {
	// Only a clean owner may request deletion, and only on the handle it
	// still owns. A later owner can reuse the same file ID, write its ticket
	// and crash before a pathname-based cleanup gets a chance to run.
	// On failure leave the ticket for recovery. Never unlink after Close.
	remove := byte(1) // FILE_DISPOSITION_INFO.DeleteFile (BOOLEAN)
	_ = windows.SetFileInformationByHandle(windows.Handle(lock.Fd()), windows.FileDispositionInfo, &remove, 1)
	lock.Close()
}
