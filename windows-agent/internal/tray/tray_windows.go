//go:build windows

package tray

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/status"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassEx       = user32.NewProc("RegisterClassExW")
	procCreateWindowEx        = user32.NewProc("CreateWindowExW")
	procDefWindowProc         = user32.NewProc("DefWindowProcW")
	procGetMessage            = user32.NewProc("GetMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessage       = user32.NewProc("DispatchMessageW")
	procPostMessage           = user32.NewProc("PostMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procLoadCursor            = user32.NewProc("LoadCursorW")
	procRegisterWindowMessage = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu       = user32.NewProc("CreatePopupMenu")
	procAppendMenu            = user32.NewProc("AppendMenuW")
	procTrackPopupMenu        = user32.NewProc("TrackPopupMenu")
	procDestroyMenu           = user32.NewProc("DestroyMenu")
	procSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	procGetCursorPos          = user32.NewProc("GetCursorPos")
	procCreateIconIndirect    = user32.NewProc("CreateIconIndirect")
	procDestroyIcon           = user32.NewProc("DestroyIcon")
	procGetSystemMetrics      = user32.NewProc("GetSystemMetrics")
	procSetWindowDisplayAffin = user32.NewProc("SetWindowDisplayAffinity")
	procSetWindowPos          = user32.NewProc("SetWindowPos")
	procShowWindow            = user32.NewProc("ShowWindow")
	procBeginPaint            = user32.NewProc("BeginPaint")
	procEndPaint              = user32.NewProc("EndPaint")
	procFillRect              = user32.NewProc("FillRect")
	procDrawText              = user32.NewProc("DrawTextW")
	procSetBkMode             = gdi32.NewProc("SetBkMode")
	procSetTextColor          = gdi32.NewProc("SetTextColor")
	procInvalidateRect        = user32.NewProc("InvalidateRect")
	procGetClientRect         = user32.NewProc("GetClientRect")
	procShellNotifyIcon       = shell32.NewProc("Shell_NotifyIconW")
	procShellExecute          = shell32.NewProc("ShellExecuteW")
	procMessageBox            = user32.NewProc("MessageBoxW")
	procCreateBitmap          = gdi32.NewProc("CreateBitmap")
	procCreateSolidBrush      = gdi32.NewProc("CreateSolidBrush")
	procDeleteObject          = gdi32.NewProc("DeleteObject")
	procCreateFont            = gdi32.NewProc("CreateFontW")
	procSelectObject          = gdi32.NewProc("SelectObject")
	procGetModuleHandle       = kernel32.NewProc("GetModuleHandleW")
)

// Window messages. WM_APP is the base for application-private messages.
const (
	wmApp       = 0x8000
	msgIcon     = wmApp + 1 // the notify icon's callback
	msgRefresh  = wmApp + 2 // state changed; rebuild from the shared buffer
	wmDestroy   = 0x0002
	wmClose     = 0x0010
	wmPaint     = 0x000F
	wmCommand   = 0x0111
	wmRButtonUp = 0x0205
	wmLButtonUp = 0x0202
	wmContext   = 0x007B
)

// Shell_NotifyIcon messages and flags.
const (
	nimAdd        = 0x0
	nimModify     = 0x1
	nimDelete     = 0x2
	nimSetVersion = 0x4

	nifMessage = 0x1
	nifIcon    = 0x2
	nifTip     = 0x4
	nifInfo    = 0x10

	niifNone    = 0x0
	niifWarning = 0x2

	notifyVersion4 = 4
)

// Menu item ids.
const (
	cmdOpenLogs = 1
	cmdAbout    = 2
)

const (
	smCXSmIcon        = 49
	smCXScreen        = 0
	wdaExcludeFromCap = 0x11 // SetWindowDisplayAffinity: hide from screen capture (Win10 2004+)
	swpNoActivate     = 0x0010
	swpShowWindow     = 0x0040
	hwndTopmost       = ^uintptr(0) // (HWND)-1
	transparentBkMode = 1
	bannerHeight      = 34
	mfString          = 0x0000
	mfGrayed          = 0x0001
	mfSeparator       = 0x0800
	tpmLeftAlign      = 0x0000
	tpmRightButton    = 0x0002
	dtCenter          = 0x1
	dtVCenter         = 0x4
	dtSingleLine      = 0x20
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     windows.Handle
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

type point struct{ X, Y int32 }
type msg struct {
	HWnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}
type rect struct{ Left, Top, Right, Bottom int32 }
type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  windows.Handle
	HbmColor windows.Handle
}
type paintStruct struct {
	Hdc         windows.Handle
	FErase      int32
	RcPaint     rect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

// tray holds the GUI thread's state. All fields are touched only on the GUI thread except
// the ones guarded by mu, which the pipe goroutine writes.
type trayState struct {
	log            *slog.Logger
	hwnd           windows.Handle
	hinst          windows.Handle
	banner         windows.Handle
	iconSize       int
	taskbarCreated uint32

	shown       View // what the icon currently reflects
	icons       map[IconState]windows.Handle
	bannerBrush windows.Handle
	bannerFont  windows.Handle
	bannerText  string

	mu       sync.Mutex
	snapshot *status.Snapshot
	pending  []Notification // session start/end and file notices, oldest first
}

var theTray *trayState

// Run shows the tray icon and pumps Windows messages until ctx is cancelled. It locks the
// OS thread for the life of the call: a window and its message loop must stay on one thread.
func Run(ctx context.Context, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	t := &trayState{log: log, icons: map[IconState]windows.Handle{}}
	theTray = t

	hinst, _, _ := procGetModuleHandle.Call(0)
	t.hinst = windows.Handle(hinst)

	sz, _, _ := procGetSystemMetrics.Call(smCXSmIcon)
	t.iconSize = int(sz)
	if t.iconSize <= 0 {
		t.iconSize = 16
	}

	taskbar, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := procRegisterWindowMessage.Call(uintptr(unsafe.Pointer(taskbar)))
	t.taskbarCreated = uint32(r)

	if err := t.createWindow(); err != nil {
		return err
	}
	t.addIcon()
	defer t.cleanup()

	// Cancellation and the pipe reader both reach the GUI thread through PostMessage, which is
	// the one user32 call documented to be safe from another thread.
	go func() {
		<-ctx.Done()
		procPostMessage.Call(uintptr(t.hwnd), wmClose, 0, 0)
	}()
	go t.readPipe(ctx)

	var m msg
	for {
		ret, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 { // 0 = WM_QUIT, -1 = error
			return nil
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func (t *trayState) createWindow() error {
	className, _ := windows.UTF16PtrFromString("WarnHackTray")
	cursor, _, _ := procLoadCursor.Call(0, 32512) // IDC_ARROW
	wc := wndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		LpfnWndProc:   windows.NewCallback(wndProc),
		HInstance:     t.hinst,
		HCursor:       windows.Handle(cursor),
		LpszClassName: className,
	}
	if r, _, err := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return err
	}
	// A message-only window (HWND_MESSAGE = -3) has no taskbar presence and still receives the
	// icon callbacks and the TaskbarCreated broadcast.
	title, _ := windows.UTF16PtrFromString("WarnHack Agent")
	hwnd, _, err := procCreateWindowEx.Call(0,
		uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, ^uintptr(2), 0, uintptr(t.hinst), 0)
	if hwnd == 0 {
		return err
	}
	t.hwnd = windows.Handle(hwnd)
	return nil
}

// wndProc dispatches on the single tray window. It reads theTray rather than closing over it
// because NewCallback needs a plain function.
func wndProc(hwnd windows.Handle, uMsg uint32, wParam, lParam uintptr) uintptr {
	t := theTray
	switch {
	case t != nil && uMsg == t.taskbarCreated:
		// Explorer restarted and forgot every icon; add ours again.
		t.addIcon()
		t.refresh()
		return 0
	case uMsg == msgIcon:
		event := uint32(lParam & 0xFFFF)
		if event == wmRButtonUp || event == wmLButtonUp || event == wmContext {
			t.showMenu()
		}
		return 0
	case uMsg == msgRefresh:
		t.refresh()
		return 0
	case uMsg == wmCommand:
		t.onCommand(uint32(wParam & 0xFFFF))
		return 0
	case uMsg == wmClose:
		procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case uMsg == wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProc.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return r
}

// readPipe streams the service's state into the shared buffer, waking the GUI thread for each
// change. A dropped pipe becomes an "offline" state and a retry.
func (t *trayState) readPipe(ctx context.Context) {
	for ctx.Err() == nil {
		c, err := status.Dial()
		if err != nil {
			t.setSnapshot(nil)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}
		for ctx.Err() == nil {
			m, err := c.Next()
			if err != nil {
				break
			}
			switch {
			case m.State != nil:
				t.setSnapshot(m.State)
			case m.Notice != nil:
				t.enqueue(Notification{Title: m.Notice.Title, Body: m.Notice.Body})
			}
		}
		c.Close()
		t.setSnapshot(nil)
	}
}

func (t *trayState) setSnapshot(s *status.Snapshot) {
	t.mu.Lock()
	// Session starts and ends are computed against the previous snapshot and queued as toasts.
	if s != nil {
		for _, n := range SessionChanges(t.snapshot, s) {
			t.pending = append(t.pending, n)
		}
	}
	t.snapshot = s
	t.mu.Unlock()
	procPostMessage.Call(uintptr(t.hwnd), msgRefresh, 0, 0)
}

func (t *trayState) enqueue(n Notification) {
	t.mu.Lock()
	t.pending = append(t.pending, n)
	t.mu.Unlock()
	procPostMessage.Call(uintptr(t.hwnd), msgRefresh, 0, 0)
}

// refresh rebuilds the icon, tooltip and banner from the latest snapshot and shows one queued
// toast. If more remain, it re-posts so they appear one after another.
func (t *trayState) refresh() {
	t.mu.Lock()
	snap := t.snapshot
	var next *Notification
	if len(t.pending) > 0 {
		n := t.pending[0]
		t.pending = t.pending[1:]
		next = &n
	}
	more := len(t.pending) > 0
	t.mu.Unlock()

	view := Build(snap, time.Now())
	t.applyView(view)
	if next != nil {
		t.showBalloon(*next, view.Icon == IconViewing)
	}
	if more {
		procPostMessage.Call(uintptr(t.hwnd), msgRefresh, 0, 0)
	}
}

func (t *trayState) applyView(v View) {
	nid := t.baseIcon()
	nid.UFlags = nifIcon | nifTip
	nid.HIcon = t.iconFor(v.Icon)
	copyUTF16(nid.SzTip[:], v.Tooltip)
	procShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&nid)))

	if v.Banner != "" {
		t.showBanner(v.Banner)
	} else {
		t.hideBanner()
	}
	t.shown = v
}

func (t *trayState) baseIcon() notifyIconData {
	return notifyIconData{
		CbSize:           uint32(unsafe.Sizeof(notifyIconData{})),
		HWnd:             t.hwnd,
		UID:              1,
		UCallbackMessage: msgIcon,
	}
}

func (t *trayState) addIcon() {
	nid := t.baseIcon()
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.HIcon = t.iconFor(IconOffline)
	copyUTF16(nid.SzTip[:], "WarnHack Agent")
	procShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	nid.UVersion = notifyVersion4
	procShellNotifyIcon.Call(nimSetVersion, uintptr(unsafe.Pointer(&nid)))
}

// iconFor builds (and caches) the HICON for a state.
func (t *trayState) iconFor(state IconState) windows.Handle {
	if h, ok := t.icons[state]; ok {
		return h
	}
	h := t.makeIcon(state)
	t.icons[state] = h
	return h
}

func (t *trayState) makeIcon(state IconState) windows.Handle {
	size := t.iconSize
	px := IconPixels(state, size)
	color, _, _ := procCreateBitmap.Call(uintptr(size), uintptr(size), 1, 32, uintptr(unsafe.Pointer(&px[0])))

	maskStride := ((size + 15) &^ 15) / 8
	mask := make([]byte, maskStride*size)
	hMask, _, _ := procCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&mask[0])))

	ii := iconInfo{FIcon: 1, HbmMask: windows.Handle(hMask), HbmColor: windows.Handle(color)}
	h, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	procDeleteObject.Call(color)
	procDeleteObject.Call(hMask)
	return windows.Handle(h)
}

func (t *trayState) showBalloon(n Notification, warn bool) {
	nid := t.baseIcon()
	nid.UFlags = nifInfo
	copyUTF16(nid.SzInfoTitle[:], n.Title)
	copyUTF16(nid.SzInfo[:], n.Body)
	if warn {
		nid.DwInfoFlags = niifWarning
	} else {
		nid.DwInfoFlags = niifNone
	}
	procShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (t *trayState) showMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	for _, line := range t.shown.Menu {
		p, _ := windows.UTF16PtrFromString(line)
		procAppendMenu.Call(menu, mfString|mfGrayed, 0, uintptr(unsafe.Pointer(p)))
	}
	procAppendMenu.Call(menu, mfSeparator, 0, 0)
	logs, _ := windows.UTF16PtrFromString("Open logs folder")
	procAppendMenu.Call(menu, mfString, cmdOpenLogs, uintptr(unsafe.Pointer(logs)))
	about, _ := windows.UTF16PtrFromString("About WarnHack")
	procAppendMenu.Call(menu, mfString, cmdAbout, uintptr(unsafe.Pointer(about)))

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	// The documented quirk: the owning window must be foreground or the menu never dismisses.
	procSetForegroundWindow.Call(uintptr(t.hwnd))
	procTrackPopupMenu.Call(menu, tpmLeftAlign|tpmRightButton,
		uintptr(pt.X), uintptr(pt.Y), 0, uintptr(t.hwnd), 0)
}

func (t *trayState) onCommand(id uint32) {
	switch id {
	case cmdOpenLogs:
		verb, _ := windows.UTF16PtrFromString("open")
		path, _ := windows.UTF16PtrFromString(logsDir())
		procShellExecute.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(path)), 0, 0, 1)
	case cmdAbout:
		body, _ := windows.UTF16PtrFromString(
			"WarnHack Agent " + t.shown.version() + "\n\nThis PC can be monitored and remotely accessed through WarnHack. " +
				"The icon turns red and a banner appears whenever someone is viewing your screen.")
		title, _ := windows.UTF16PtrFromString("About WarnHack")
		procMessageBox.Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), 0)
	}
}

func (t *trayState) cleanup() {
	nid := t.baseIcon()
	procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	for _, h := range t.icons {
		procDestroyIcon.Call(uintptr(h))
	}
	t.hideBanner()
	if t.bannerBrush != 0 {
		procDeleteObject.Call(uintptr(t.bannerBrush))
	}
	if t.bannerFont != 0 {
		procDeleteObject.Call(uintptr(t.bannerFont))
	}
}
