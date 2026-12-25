//go:build windows

package tray

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The banner is a thin red bar across the top of the screen, shown for as long as a remote
// session is live. It is click-through (WS_EX_TRANSPARENT) so it never gets in the user's way,
// stays on top, takes no focus, and on Windows 10 2004+ is hidden from the screen capture so
// the remote viewer does not see it drawn over their own view.

const (
	wsPopup         = 0x80000000
	wsExTopmost     = 0x00000008
	wsExToolWindow  = 0x00000080
	wsExNoActivate  = 0x08000000
	wsExTransparent = 0x00000020

	swHide           = 0
	swShowNoActivate = 4

	bannerColor = 0x002F2FD3 // COLORREF (0x00BBGGRR) of red D32F2F
	textWhite   = 0x00FFFFFF
)

// showBanner creates the banner on first use, sets its text, positions it and shows it.
func (t *trayState) showBanner(text string) {
	t.bannerText = text
	if t.banner == 0 {
		if !t.createBanner() {
			return
		}
	}
	t.positionBanner()
	procShowWindow.Call(uintptr(t.banner), swShowNoActivate)
	// Repaint with the new text.
	procInvalidateRect.Call(uintptr(t.banner), 0, 1)
}

func (t *trayState) hideBanner() {
	if t.banner != 0 {
		procShowWindow.Call(uintptr(t.banner), swHide)
	}
}

func (t *trayState) createBanner() bool {
	className, _ := windows.UTF16PtrFromString("WarnHackBanner")
	wc := wndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		LpfnWndProc:   windows.NewCallback(bannerProc),
		HInstance:     t.hinst,
		LpszClassName: className,
	}
	// A second RegisterClassEx for a class already registered fails harmlessly; CreateWindowEx
	// is what matters.
	procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowEx.Call(
		wsExTopmost|wsExToolWindow|wsExNoActivate|wsExTransparent,
		uintptr(unsafe.Pointer(className)), 0,
		wsPopup, 0, 0, 0, 0, 0, 0, uintptr(t.hinst), 0)
	if hwnd == 0 {
		return false
	}
	t.banner = windows.Handle(hwnd)
	// Keep the banner out of the remote viewer's capture. Ignored on Windows older than 2004,
	// where the banner simply appears in the stream too — still better than no indicator.
	procSetWindowDisplayAffin.Call(uintptr(t.banner), wdaExcludeFromCap)

	brush, _, _ := procCreateSolidBrush.Call(bannerColor)
	t.bannerBrush = windows.Handle(brush)
	face, _ := windows.UTF16PtrFromString("Segoe UI")
	f, _, _ := procCreateFont.Call(^uintptr(17), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 0, 0, uintptr(unsafe.Pointer(face)))
	t.bannerFont = windows.Handle(f)
	return true
}

func (t *trayState) positionBanner() {
	w, _, _ := procGetSystemMetrics.Call(smCXScreen)
	width := int32(560)
	if int32(w) < width {
		width = int32(w)
	}
	x := (int32(w) - width) / 2
	procSetWindowPos.Call(uintptr(t.banner), hwndTopmost,
		uintptr(x), 0, uintptr(width), uintptr(int32(bannerHeight)), swpNoActivate|swpShowWindow)
}

// bannerProc paints the bar. It reads theTray.bannerText, which only the GUI thread writes.
func bannerProc(hwnd windows.Handle, uMsg uint32, wParam, lParam uintptr) uintptr {
	if uMsg == wmPaint {
		t := theTray
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))

		var rc rect
		procGetClientRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&rc)))
		if t.bannerBrush != 0 {
			procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), uintptr(t.bannerBrush))
		}
		procSetBkMode.Call(hdc, transparentBkMode)
		procSetTextColor.Call(hdc, textWhite)
		if t.bannerFont != 0 {
			procSelectObject.Call(hdc, uintptr(t.bannerFont))
		}
		text, _ := windows.UTF16PtrFromString(t.bannerText)
		procDrawText.Call(hdc, uintptr(unsafe.Pointer(text)), ^uintptr(0),
			uintptr(unsafe.Pointer(&rc)), dtCenter|dtVCenter|dtSingleLine)

		procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		return 0
	}
	r, _, _ := procDefWindowProc.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return r
}

// copyUTF16 writes s into a fixed WCHAR buffer, truncated to fit with a null terminator.
func copyUTF16(dst []uint16, s string) {
	enc := windows.StringToUTF16(s)
	if len(enc) > len(dst) {
		enc = enc[:len(dst)]
		enc[len(enc)-1] = 0
	}
	copy(dst, enc)
}

// logsDir is where the agent writes its log, used by the tray's "Open logs folder".
func logsDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "WarnHack", "rdp-agent", "logs")
	}
	return `C:\ProgramData\WarnHack\rdp-agent\logs`
}
