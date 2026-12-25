package input

import (
	"errors"
	"testing"
)

func TestNormalizeMapsCornersToTheFullRange(t *testing.T) {
	s := Screen{Width: 1920, Height: 1080}

	nx, ny, err := Normalize(0, 0, s)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if nx != 0 || ny != 0 {
		t.Errorf("top-left mapped to (%d,%d), want (0,0)", nx, ny)
	}

	// The bottom-right pixel is 1919,1079. Dividing by the extent rather than extent-1
	// means it lands just short of 65535, which is correct and is what Windows does.
	nx, ny, err = Normalize(1919, 1079, s)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if nx < 65400 || nx > absoluteRange {
		t.Errorf("bottom-right x mapped to %d, want close to %d", nx, absoluteRange)
	}
	if ny < 65400 || ny > absoluteRange {
		t.Errorf("bottom-right y mapped to %d, want close to %d", ny, absoluteRange)
	}
}

func TestNormalizeCentre(t *testing.T) {
	s := Screen{Width: 1920, Height: 1080}
	nx, ny, err := Normalize(960, 540, s)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	// Half of 65535 is 32767.5; truncation puts it at 32767 or 32768.
	if nx < 32700 || nx > 32800 {
		t.Errorf("centre x mapped to %d, want ~32767", nx)
	}
	if ny < 32700 || ny > 32800 {
		t.Errorf("centre y mapped to %d, want ~32767", ny)
	}
}

// A viewer whose surface is slightly out of step with the capture geometry should still be
// able to point at the edge, so out-of-range input is clamped rather than rejected.
func TestNormalizeClampsOutOfRange(t *testing.T) {
	s := Screen{Width: 1920, Height: 1080}

	nx, ny, _ := Normalize(5000, 5000, s)
	if nx != absoluteRange || ny != absoluteRange {
		t.Errorf("beyond bottom-right mapped to (%d,%d), want both %d", nx, ny, absoluteRange)
	}

	nx, ny, _ = Normalize(-100, -100, s)
	if nx != 0 || ny != 0 {
		t.Errorf("negative mapped to (%d,%d), want (0,0)", nx, ny)
	}
}

// Session 0 reports a phantom resolution, and a helper that read geometry from the wrong
// place would silently put the pointer somewhere else. A zero Screen must refuse.
func TestNormalizeRefusesInvalidGeometry(t *testing.T) {
	for _, s := range []Screen{{}, {Width: 1920}, {Height: 1080}, {Width: -1, Height: -1}} {
		if _, _, err := Normalize(10, 10, s); !errors.Is(err, ErrNoScreen) {
			t.Errorf("Normalize with geometry %+v = %v, want ErrNoScreen", s, err)
		}
	}
}

func TestScreenValid(t *testing.T) {
	if (Screen{Width: 1, Height: 1}).Valid() != true {
		t.Error("1x1 should be valid")
	}
	if (Screen{}).Valid() {
		t.Error("zero geometry should be invalid")
	}
}

// The extended-key flag is the single most common cause of "the arrow keys do nothing" in a
// remote input implementation: without it Windows treats them as numeric-keypad twins.
func TestExtendedKeysAreFlagged(t *testing.T) {
	mustBeExtended := map[uint16]string{
		0x25: "Left", 0x26: "Up", 0x27: "Right", 0x28: "Down",
		0x21: "PageUp", 0x22: "PageDown", 0x23: "End", 0x24: "Home",
		0x2D: "Insert", 0x2E: "Delete",
		0xA3: "RightControl", 0xA5: "RightAlt",
		0x5B: "LeftWin", 0x5C: "RightWin",
		0x90: "NumLock", 0x6F: "NumpadDivide",
	}
	for vk, name := range mustBeExtended {
		if !isExtendedKey(vk) {
			t.Errorf("%s (0x%02X) must be flagged extended, or Windows treats it as a keypad key", name, vk)
		}
	}

	mustNotBeExtended := map[uint16]string{
		0x41: "A", 0x5A: "Z", 0x30: "0",
		0x0D: "Enter", 0x20: "Space", 0x1B: "Escape", 0x09: "Tab",
		0x10: "Shift", 0x11: "Control", 0x12: "Alt",
		0x70: "F1", 0x60: "Numpad0",
	}
	for vk, name := range mustNotBeExtended {
		if isExtendedKey(vk) {
			t.Errorf("%s (0x%02X) must not be flagged extended", name, vk)
		}
	}
}

func TestValidateKeyEvent(t *testing.T) {
	if err := (Event{Type: EventKey, VirtualKey: 0x41, Down: true}).Validate(); err != nil {
		t.Errorf("a valid key event was rejected: %v", err)
	}
	// A zero virtual key means the viewer failed to map something and should not have sent
	// it; injecting VK 0 would press an unpredictable key.
	if err := (Event{Type: EventKey, VirtualKey: 0}).Validate(); err == nil {
		t.Error("a key event with no virtual key was accepted")
	}
}

func TestValidatePointerEvent(t *testing.T) {
	for _, b := range []Button{ButtonLeft, ButtonMiddle, ButtonRight} {
		if err := (Event{Type: EventPointer, Button: b}).Validate(); err != nil {
			t.Errorf("button %d rejected: %v", b, err)
		}
	}
	for _, b := range []Button{0, 4, 200} {
		if err := (Event{Type: EventPointer, Button: b}).Validate(); err == nil {
			t.Errorf("unknown button %d was accepted", b)
		}
	}
}

func TestValidateScrollEvent(t *testing.T) {
	if err := (Event{Type: EventScroll, DY: 3}).Validate(); err != nil {
		t.Errorf("a valid scroll was rejected: %v", err)
	}
	if err := (Event{Type: EventScroll, DX: -1}).Validate(); err != nil {
		t.Errorf("a horizontal scroll was rejected: %v", err)
	}
	// A scroll with no delta is a frame the viewer should not have sent.
	if err := (Event{Type: EventScroll}).Validate(); err == nil {
		t.Error("a scroll with no delta was accepted")
	}
}

func TestValidateRejectsUnknownEventType(t *testing.T) {
	if err := (Event{Type: EventType(0x99)}).Validate(); err == nil {
		t.Error("an unknown event type was accepted")
	}
}

// Motion coordinates are deliberately not range-checked at validation; they are clamped at
// normalisation instead.
func TestMotionEventNeedsNoCoordinateValidation(t *testing.T) {
	if err := (Event{Type: EventMotion, X: -50, Y: 99999}).Validate(); err != nil {
		t.Errorf("motion validation should defer to clamping, got %v", err)
	}
}

// The event type bytes are shared with the RDP_Media_Protocol INPUT frame, so translating a
// received frame is a field copy. A mismatch here would silently inject the wrong event kind.
func TestEventTypeValuesMatchTheProtocol(t *testing.T) {
	if EventKey != 0x01 || EventPointer != 0x02 || EventMotion != 0x03 || EventScroll != 0x04 {
		t.Fatal("event type values must match the protocol's INPUT event type byte")
	}
}

func TestEventTypeStrings(t *testing.T) {
	if EventKey.String() != "key" || EventScroll.String() != "scroll" {
		t.Error("event type names are used in logs and must be readable")
	}
	if got := EventType(0x99).String(); got != "unknown(0x99)" {
		t.Errorf("unknown type rendered as %q", got)
	}
}

func TestWheelDeltaIsTheWindowsNotch(t *testing.T) {
	if WheelDelta != 120 {
		t.Fatalf("WheelDelta = %d, want the Windows convention of 120", WheelDelta)
	}
}

func TestFromCaptureIsIdentityOnThePrimaryDisplay(t *testing.T) {
	s := Screen{Width: 1920, Height: 1080}
	if x, y := s.FromCapture(100, 200, 0, 0); x != 100 || y != 200 {
		t.Fatalf("FromCapture = (%d, %d), want (100, 200)", x, y)
	}
}

func TestFromCaptureOffsetsASecondaryMonitor(t *testing.T) {
	// A 1280-wide monitor left of a 1920-wide primary: the virtual desktop starts at
	// x=-1280, and the primary output sits at x=0 on it.
	s := Screen{Left: -1280, Top: 0, Width: 3200, Height: 1080}

	// A click at the primary's left edge is 1280 pixels into the virtual desktop.
	if x, _ := s.FromCapture(0, 0, 0, 0); x != 1280 {
		t.Fatalf("primary-output x = %d, want 1280", x)
	}
	// Capturing the left monitor instead: its left edge is the virtual desktop's.
	if x, _ := s.FromCapture(0, 0, -1280, 0); x != 0 {
		t.Fatalf("left-output x = %d, want 0", x)
	}
}
