//go:build windows

package input

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32 = windows.NewLazySystemDLL("user32.dll")
	sas    = windows.NewLazySystemDLL("sas.dll")

	procSendSAS = sas.NewProc("SendSAS")

	procSendInput        = user32.NewProc("SendInput")
	procGetCursorPos     = user32.NewProc("GetCursorPos")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	procMapVirtualKeyW   = user32.NewProc("MapVirtualKeyW")
)

// mapvkVKToVSC is MAPVK_VK_TO_VSC: virtual key to scan code.
const mapvkVKToVSC = 0

// INPUT types.
const (
	inputMouse    = 0
	inputKeyboard = 1
)

// MOUSEINPUT flags.
const (
	mouseEventMove        = 0x0001
	mouseEventLeftDown    = 0x0002
	mouseEventLeftUp      = 0x0004
	mouseEventRightDown   = 0x0008
	mouseEventRightUp     = 0x0010
	mouseEventMiddleDown  = 0x0020
	mouseEventMiddleUp    = 0x0040
	mouseEventWheel       = 0x0800
	mouseEventHWheel      = 0x1000
	mouseEventVirtualDesk = 0x4000
	mouseEventAbsolute    = 0x8000
)

// KEYBDINPUT flags.
const (
	keyEventExtendedKey = 0x0001
	keyEventKeyUp       = 0x0002
)

// SM_CXVIRTUALSCREEN / SM_CYVIRTUALSCREEN.
const (
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
	smCXScreen        = 0
	smCYScreen        = 1
)

// rawInput mirrors the Win32 INPUT structure.
//
// On x64 the union is 8-byte aligned, so there are 4 bytes of padding after Type and the
// whole structure is 40 bytes. Getting that wrong makes SendInput return 0 with no useful
// error, because the size passed to it must match exactly.
type rawInput struct {
	Type uint32
	_    uint32   // alignment padding; MUST be present on x64
	Data [32]byte // large enough for MOUSEINPUT, the biggest union member
}

// mouseInput mirrors MOUSEINPUT.
type mouseInput struct {
	Dx        int32
	Dy        int32
	MouseData uint32
	Flags     uint32
	Time      uint32
	ExtraInfo uintptr
}

// keybdInput mirrors KEYBDINPUT.
type keybdInput struct {
	Vk        uint16
	Scan      uint16
	Flags     uint32
	Time      uint32
	ExtraInfo uintptr
}

// CurrentScreen reads the desktop geometry of the calling process's session.
//
// Must be called from the helper's session, not from the service. Session 0 reports a phantom
// resolution — measured at 1024x768 against a real 1536x864 desktop — so normalising
// coordinates against geometry read there puts the pointer in the wrong place.
//
// The helper must also be DPI aware (display.EnableDPIAwareness). Otherwise these metrics are
// virtualised to logical pixels on a scaled display, while capture is in physical pixels.
func CurrentScreen() Screen {
	w, _, _ := procGetSystemMetrics.Call(smCXVirtualScreen)
	h, _, _ := procGetSystemMetrics.Call(smCYVirtualScreen)
	if int32(w) > 0 && int32(h) > 0 {
		// The origin is signed: a monitor left of the primary makes it negative, and
		// uintptr-to-int32 preserves that.
		l, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
		t, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
		return Screen{Left: int32(l), Top: int32(t), Width: int32(w), Height: int32(h)}
	}
	// Fall back to the primary display if the virtual-screen metrics are unavailable.
	w, _, _ = procGetSystemMetrics.Call(smCXScreen)
	h, _, _ = procGetSystemMetrics.Call(smCYScreen)
	return Screen{Width: int32(w), Height: int32(h)}
}

// Inject sends a batch of events to the Windows input queue.
//
// Events are submitted in one SendInput call so Windows keeps them contiguous: interleaving
// another process's input between a key-down and its key-up would corrupt modifier state.
// The viewer sends each discrete event as its own frame, so a batch is
// usually one event, but the API accepts more for the coalesced motion case.
func Inject(events []Event, screen Screen) error {
	if len(events) == 0 {
		return nil
	}

	raws := make([]rawInput, 0, len(events)*2)
	for _, e := range events {
		if err := e.Validate(); err != nil {
			return err
		}
		converted, err := toRaw(e, screen)
		if err != nil {
			return err
		}
		raws = append(raws, converted...)
	}

	sent, _, err := procSendInput.Call(
		uintptr(len(raws)),
		uintptr(unsafe.Pointer(&raws[0])),
		unsafe.Sizeof(rawInput{}),
	)
	if int(sent) != len(raws) {
		// SendInput returning short means the input was blocked, most often by UIPI:
		// a lower-integrity process cannot inject into a higher-integrity window. The
		// helper runs as the logged-on user, so this shows up against elevated windows.
		return fmt.Errorf("SendInput injected %d of %d events: %w", sent, len(raws), err)
	}
	return nil
}

// toRaw converts one Event into the one or two INPUT structures Windows needs.
func toRaw(e Event, screen Screen) ([]rawInput, error) {
	switch e.Type {
	case EventKey:
		flags := uint32(0)
		if !e.Down {
			flags |= keyEventKeyUp
		}
		// Without EXTENDEDKEY the arrow cluster and right-hand modifiers are silently
		// interpreted as their numeric-keypad equivalents.
		if isExtendedKey(e.VirtualKey) {
			flags |= keyEventExtendedKey
		}
		return []rawInput{packKeyboard(keybdInput{Vk: e.VirtualKey, Scan: scanCode(e.VirtualKey), Flags: flags})}, nil

	case EventMotion:
		nx, ny, err := Normalize(e.X, e.Y, screen)
		if err != nil {
			return nil, err
		}
		return []rawInput{packMouse(mouseInput{
			Dx:    nx,
			Dy:    ny,
			Flags: mouseEventMove | mouseEventAbsolute | mouseEventVirtualDesk,
		})}, nil

	case EventPointer:
		// Move first, then click. A click without a preceding move lands wherever the
		// pointer happened to be, which is the classic "clicked the wrong thing" bug when
		// the viewer's pointer and the host's have drifted apart.
		nx, ny, err := Normalize(e.X, e.Y, screen)
		if err != nil {
			return nil, err
		}
		move := packMouse(mouseInput{
			Dx:    nx,
			Dy:    ny,
			Flags: mouseEventMove | mouseEventAbsolute | mouseEventVirtualDesk,
		})

		var click uint32
		switch e.Button {
		case ButtonLeft:
			click = mouseEventLeftDown
			if !e.Down {
				click = mouseEventLeftUp
			}
		case ButtonMiddle:
			click = mouseEventMiddleDown
			if !e.Down {
				click = mouseEventMiddleUp
			}
		case ButtonRight:
			click = mouseEventRightDown
			if !e.Down {
				click = mouseEventRightUp
			}
		}
		return []rawInput{move, packMouse(mouseInput{
			Dx:    nx,
			Dy:    ny,
			Flags: click | mouseEventAbsolute | mouseEventVirtualDesk,
		})}, nil

	case EventScroll:
		var out []rawInput
		if e.DY != 0 {
			out = append(out, packMouse(mouseInput{
				MouseData: uint32(int32(e.DY) * WheelDelta),
				Flags:     mouseEventWheel,
			}))
		}
		if e.DX != 0 {
			out = append(out, packMouse(mouseInput{
				MouseData: uint32(int32(e.DX) * WheelDelta),
				Flags:     mouseEventHWheel,
			}))
		}
		return out, nil
	}
	return nil, fmt.Errorf("unhandled event type %s", e.Type)
}

// scanCode returns the hardware scan code for a virtual key, or 0 when there is none.
//
// Injected with the virtual key, not instead of it (KEYEVENTF_SCANCODE stays clear): most
// applications read wVk, but console hosts, games and nested remote-desktop clients read
// wScan, and with it left at 0 they see a key with no physical identity and drop it.
func scanCode(vk uint16) uint16 {
	sc, _, _ := procMapVirtualKeyW.Call(uintptr(vk), mapvkVKToVSC)
	return uint16(sc)
}

func packMouse(mi mouseInput) rawInput {
	r := rawInput{Type: inputMouse}
	*(*mouseInput)(unsafe.Pointer(&r.Data[0])) = mi
	return r
}

func packKeyboard(ki keybdInput) rawInput {
	r := rawInput{Type: inputKeyboard}
	*(*keybdInput)(unsafe.Pointer(&r.Data[0])) = ki
	return r
}

// SendSAS generates the secure attention sequence (Ctrl+Alt+Del).
//
// SendInput cannot produce it: the SAS is handled by Winlogon below the input queue precisely so
// that no application can fake it. SendSAS(FALSE) asks the system to generate it on behalf of the
// current session. It succeeds only for a caller running as SYSTEM (or when the
// SoftwareSASGeneration policy permits services); the capture helper runs as SYSTEM, which is why
// this is reachable here and would silently do nothing from an ordinary user process.
//
// The BOOL argument is asUser: FALSE means "generate for the session Winlogon is watching", which
// is what a remote operator wants.
func SendSAS() error {
	// SendSAS returns void; a non-zero last error is the only failure signal, and even that is
	// unreliable, so a success here means "the call was made", not "the dialog appeared".
	if err := procSendSAS.Find(); err != nil {
		return fmt.Errorf("SendSAS unavailable: %w", err)
	}
	procSendSAS.Call(0)
	return nil
}

// CursorPos returns the current pointer position in desktop pixels.
//
// Used to verify that injection actually took effect: SendInput returning success only means
// the event entered the queue, while the cursor having moved means it was processed.
func CursorPos() (x, y int32, err error) {
	var pt struct{ X, Y int32 }
	ret, _, callErr := procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	if ret == 0 {
		return 0, 0, fmt.Errorf("GetCursorPos: %w", callErr)
	}
	return pt.X, pt.Y, nil
}

// Measure injects one event and reports how long the call took.
//
// The budget is 10 ms at the 95th percentile and 30 ms for any single event,
// measured to completion of injection. This is the measurement, not an estimate.
func Measure(e Event, screen Screen) (time.Duration, error) {
	start := time.Now()
	err := Inject([]Event{e}, screen)
	return time.Since(start), err
}
