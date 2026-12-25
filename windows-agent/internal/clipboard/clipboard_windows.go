//go:build windows

package clipboard

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procEmptyClipboard             = user32.NewProc("EmptyClipboard")
	procGetClipboardData           = user32.NewProc("GetClipboardData")
	procSetClipboardData           = user32.NewProc("SetClipboardData")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	procGetClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")

	procGlobalAlloc  = kernel32.NewProc("GlobalAlloc")
	procGlobalFree   = kernel32.NewProc("GlobalFree")
	procGlobalLock   = kernel32.NewProc("GlobalLock")
	procGlobalUnlock = kernel32.NewProc("GlobalUnlock")
)

// CF_UNICODETEXT is the UTF-16 text clipboard format; the only one this package handles.
const cfUnicodeText = 13

// GMEM_MOVEABLE is required for clipboard memory: SetClipboardData takes ownership of a moveable
// global, and passing a fixed allocation makes it fail.
const gmemMoveable = 0x0002

// System returns the live Windows clipboard of the calling session.
func System() Clipboard { return winClipboard{} }

type winClipboard struct{}

// open retries OpenClipboard briefly: another process may hold it open for a moment, and the
// documented remedy is to try again rather than fail the whole operation.
func open() error {
	var lastErr error
	for i := 0; i < 10; i++ {
		if r, _, err := procOpenClipboard.Call(0); r != 0 {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("OpenClipboard: %w", lastErr)
}

func (winClipboard) SequenceNumber() uint32 {
	r, _, _ := procGetClipboardSequenceNumber.Call()
	return uint32(r)
}

func (winClipboard) GetText() (string, error) {
	if r, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText); r == 0 {
		// Non-text clipboard (an image, files): nothing to mirror as text.
		return "", nil
	}
	if err := open(); err != nil {
		return "", err
	}
	defer procCloseClipboard.Call()

	h, _, err := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", fmt.Errorf("GetClipboardData: %w", err)
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return "", fmt.Errorf("GlobalLock failed")
	}
	defer procGlobalUnlock.Call(h)

	// The locked handle addresses clipboard-owned global memory, not the Go heap, so it does not
	// move and the uintptr→Pointer conversion is sound (go vet flags the pattern without knowing
	// the memory is fixed). Copy the string out before CloseClipboard invalidates it.
	s := windows.UTF16PtrToString((*uint16)(unsafe.Pointer(ptr))) //nolint:govet
	return s, nil
}

func (winClipboard) SetText(text string) error {
	u16, err := windows.UTF16FromString(text)
	if err != nil {
		return fmt.Errorf("clipboard text is not valid UTF-16: %w", err)
	}
	size := uintptr(len(u16) * 2) // includes the terminating NUL from UTF16FromString

	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, size)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc(%d): %w", size, allocErr)
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed")
	}
	// GlobalAlloc memory is fixed, not Go-managed, so this uintptr→Pointer is sound; see GetText.
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(u16)) //nolint:govet
	copy(dst, u16)
	procGlobalUnlock.Call(hMem)

	if err := open(); err != nil {
		procGlobalFree.Call(hMem)
		return err
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()
	if r, _, setErr := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		// Ownership did not transfer, so we must still free it.
		procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData: %w", setErr)
	}
	// On success the clipboard owns hMem; freeing it here would be a double free.
	return nil
}
