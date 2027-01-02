// SPDX-License-Identifier: GPL-3.0-or-later
package systemproxy

import (
	"path/filepath"
	"runtime"
	"unsafe"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"golang.org/x/sys/windows"
)

// INTERNET_PER_CONN_OPTION_LISTW for the default (LAN) connection, Win64.
// The union in the first record holds a DWORD. Keeping it distinct from
// the two string records prevents Go from scanning a flag as a pointer.
type list struct {
	Size         uint32
	Connection   *uint16
	Count, Index uint32
	Options      *records
}

type records struct {
	FlagID, _   uint32
	Flags, _    uint32
	ServerID, _ uint32
	Server      *uint16
	BypassID, _ uint32
	Bypass      *uint16
}

func lan(flags uint32) *list {
	return &list{Size: uint32(unsafe.Sizeof(list{})), Count: 3, Options: &records{FlagID: flags, ServerID: 2, BypassID: 3}}
}

var (
	dll   = windows.NewLazySystemDLL("wininet.dll")
	set   = dll.NewProc("InternetSetOptionW")
	query = dll.NewProc("InternetQueryOptionW")
	free  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

const perConnection = 75

type wininet struct{}

func readLAN(flags uint32) (options, error) {
	l := lan(flags)
	n := l.Size
	ok, _, _ := query.Call(0, perConnection, uintptr(unsafe.Pointer(l)), uintptr(unsafe.Pointer(&n)))
	r := l.Options
	if r.Server != nil {
		defer free.Call(uintptr(unsafe.Pointer(r.Server)))
	}
	if r.Bypass != nil {
		defer free.Call(uintptr(unsafe.Pointer(r.Bypass)))
	}
	if ok == 0 {
		return options{}, failed
	}
	return options{r.Flags, windows.UTF16PtrToString(r.Server), windows.UTF16PtrToString(r.Bypass)}, nil
}

func (wininet) read() (options, error) {
	if v, err := readLAN(10); err == nil {
		return v, nil
	} // INTERNET_PER_CONN_FLAGS_UI
	return readLAN(1)
}

func (wininet) set(v options) error {
	l := lan(1) // always write INTERNET_PER_CONN_FLAGS, even when read via FLAGS_UI
	var err error
	l.Options.Flags = v.Flags
	if l.Options.Server, err = windows.UTF16PtrFromString(v.Server); err != nil {
		return failed
	}
	if l.Options.Bypass, err = windows.UTF16PtrFromString(v.Bypass); err != nil {
		return failed
	}
	ok, _, _ := set.Call(0, perConnection, uintptr(unsafe.Pointer(l)), uintptr(l.Size))
	runtime.KeepAlive(l)
	if ok == 0 {
		return failed
	}
	return nil
}
func (wininet) notify() error {
	for _, option := range []uintptr{39, 37} {
		if ok, _, _ := set.Call(0, option, 0, 0); ok == 0 {
			return failed
		}
	}
	return nil
}

const Available = true

func Run(action, path string, port int) error {
	if !filepath.IsAbs(path) || filepath.Base(path) != "native-proxy.state" {
		return config.Invalid("state", "absolute path to native-proxy.state required")
	}
	// Electron also serializes backend changes, but a delayed helper process
	// or second CLI invocation must not race it. No credentials cross argv.
	name, _ := windows.UTF16PtrFromString(`Local\Obhod.Native.UserProxy.v1`)
	h, err := windows.CreateMutex(nil, false, name)
	if h != 0 {
		defer windows.CloseHandle(h)
	}
	if err != nil || h == 0 {
		return config.Fail("conflict", "system-proxy", "another proxy operation is in progress")
	}
	return change(wininet{}, persist.File{Path: path}, action, port)
}
