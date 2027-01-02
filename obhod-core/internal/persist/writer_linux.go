// SPDX-License-Identifier: GPL-3.0-or-later
package persist

import (
	"os"
	"syscall"
)

func journalKey(base string) string { return base }

func lockFile(path string) (*os.File, error) {
	lock, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(lock.Fd()), &st) != nil || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) ||
		st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&077 != 0 ||
		syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return nil, errOwner
	}
	return lock, nil
}

func releaseFile(lock *os.File) {
	defer lock.Close()
	// An opener blocked on the old inode must revalidate the pathname.
	if info, err := lock.Stat(); err == nil && samePath(info, lock.Name()) {
		_ = os.Remove(lock.Name())
	}
}
