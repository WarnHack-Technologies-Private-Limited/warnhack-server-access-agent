//go:build windows

package interactive

import (
	"fmt"

	"golang.org/x/sys/windows"
)

var (
	user32 = windows.NewLazySystemDLL("user32.dll")

	procOpenInputDesktop   = user32.NewProc("OpenInputDesktop")
	procSetThreadDesktop   = user32.NewProc("SetThreadDesktop")
	procCloseDesktop       = user32.NewProc("CloseDesktop")
	procGetThreadDesktop   = user32.NewProc("GetThreadDesktop")
	procGetCurrentThreadID = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCurrentThreadId")
)

// DESKTOP access rights needed to read a desktop and attach a thread to it.
const (
	desktopReadObjects  = 0x0001
	desktopWriteObjects = 0x0080
	genericRead         = 0x80000000
)

// ReattachInputDesktop points the calling thread at whichever desktop is currently receiving
// input, so capture built afterwards runs on the right one.
//
// This is what follows a UAC prompt or the lock screen: those draw on the secure desktop
// (winsta0\Winlogon), and a thread still attached to winsta0\default captures a frozen or black
// image. OpenInputDesktop returns the active desktop; SetThreadDesktop moves this thread onto
// it. Only a SYSTEM process may open the secure desktop, which is why the capture helper runs as
// SYSTEM.
//
// The caller must hold runtime.LockOSThread(), so the switch applies to the one OS thread that
// will create the duplication. The encode pump already does.
func ReattachInputDesktop() error {
	// OpenInputDesktop(dwFlags=0, fInherit=FALSE, dwDesiredAccess).
	h, _, err := procOpenInputDesktop.Call(
		0,
		0,
		uintptr(genericRead|desktopReadObjects|desktopWriteObjects),
	)
	if h == 0 {
		return fmt.Errorf("OpenInputDesktop: %w", err)
	}

	// Remember the old desktop so it can be closed after the switch — but only once the switch
	// succeeds, because SetThreadDesktop fails if the thread still has windows on the old one.
	old, _, _ := procGetThreadDesktop.Call(currentThreadID())

	if r, _, setErr := procSetThreadDesktop.Call(h); r == 0 {
		procCloseDesktop.Call(h)
		return fmt.Errorf("SetThreadDesktop: %w", setErr)
	}
	if old != 0 && old != h {
		procCloseDesktop.Call(old)
	}
	return nil
}

func currentThreadID() uintptr {
	id, _, _ := procGetCurrentThreadID.Call()
	return id
}
