//go:build windows

package config

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procReplaceFileW = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

// replaceFile puts from in the place of to. ReplaceFileW keeps the ACL of the file it
// replaces, which a rename would swap for the one inherited from the directory.
func replaceFile(from, to string) error {
	if _, err := os.Stat(to); err == nil {
		toPtr, err := windows.UTF16PtrFromString(to)
		if err != nil {
			return err
		}
		fromPtr, err := windows.UTF16PtrFromString(from)
		if err != nil {
			return err
		}
		ok, _, _ := procReplaceFileW.Call(
			uintptr(unsafe.Pointer(toPtr)), uintptr(unsafe.Pointer(fromPtr)), 0, 0, 0, 0)
		if ok != 0 {
			return nil
		}
	}
	// First write, or ReplaceFileW is not possible here. Saving the token matters more
	// than a custom ACL: without it the next start uses an old one.
	return os.Rename(from, to)
}
