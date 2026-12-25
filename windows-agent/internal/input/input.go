// Package input injects keyboard and pointer events into the Windows input queue.
//
// The viewer has already mapped browser key codes to Windows virtual key codes and converted
// pointer positions into the captured desktop's coordinate space, so
// this package receives events that are already in Windows terms and does not re-interpret
// them. Anything the viewer could not map, it never sent.
//
// Injection may take 10 ms at the 95th percentile and 30 ms worst case,
// measured from completion of frame receipt to completion of injection. SendInput is
// synchronous and cheap, so the budget is comfortable — but Measure() exists so that is a
// measured claim rather than an assumed one.
//
// This file holds the platform-independent event model and coordinate maths, both testable
// anywhere. The syscalls live in input_windows.go.
package input

import (
	"errors"
	"fmt"
)

// EventType matches the RDP_Media_Protocol INPUT frame's event type byte, so translating a
// received frame into an Event is a field copy rather than a mapping table.
type EventType uint8

const (
	EventKey     EventType = 0x01
	EventPointer EventType = 0x02
	EventMotion  EventType = 0x03
	EventScroll  EventType = 0x04
)

func (e EventType) String() string {
	switch e {
	case EventKey:
		return "key"
	case EventPointer:
		return "pointer"
	case EventMotion:
		return "motion"
	case EventScroll:
		return "scroll"
	default:
		return fmt.Sprintf("unknown(0x%02x)", uint8(e))
	}
}

// Button identifies a pointer button. Values match the protocol's buttons byte.
type Button uint8

const (
	ButtonLeft   Button = 1
	ButtonMiddle Button = 2
	ButtonRight  Button = 3
)

// Event is one input event to inject.
type Event struct {
	Type EventType

	// VirtualKey is a Windows virtual key code, for EventKey.
	VirtualKey uint16
	// Down distinguishes press from release, for EventKey and EventPointer.
	Down bool

	// X, Y are in the captured desktop's pixel coordinate space, for EventPointer and
	// EventMotion. They are normalised to the absolute 0..65535 range before injection.
	X, Y int32

	// Button is the pointer button, for EventPointer.
	Button Button

	// DX, DY are scroll deltas in wheel notches, for EventScroll. Positive DY scrolls up,
	// matching the Windows convention rather than the browser's — the viewer negates.
	DX, DY int16
}

// Screen describes the desktop geometry that pointer coordinates are relative to.
//
// Injection needs this because SendInput's absolute mode works in a normalised 0..65535
// space, not pixels. Getting the geometry from the wrong session is a real hazard: session 0
// reports a phantom resolution, so a helper must read this from its own session.
type Screen struct {
	// Left, Top are the virtual desktop's top-left corner. Negative when a monitor sits
	// left of or above the primary display.
	Left, Top     int32
	Width, Height int32
}

// FromCapture converts a point on a captured output into this screen's space, which is
// what Normalize expects.
//
// The viewer reports pointer positions relative to the surface it is shown, which is one
// output. SendInput's absolute mode with MOUSEEVENTF_VIRTUALDESK spans the whole virtual
// desktop. On one monitor the two coincide; on several, skipping this offset puts clicks on
// the wrong monitor.
func (s Screen) FromCapture(x, y, outputLeft, outputTop int32) (int32, int32) {
	return x + outputLeft - s.Left, y + outputTop - s.Top
}

// Valid reports whether the geometry is usable.
func (s Screen) Valid() bool { return s.Width > 0 && s.Height > 0 }

// ErrNoScreen means the desktop geometry is unknown or degenerate, so absolute pointer
// coordinates cannot be normalised.
var ErrNoScreen = errors.New("desktop geometry is unknown; cannot normalise absolute pointer coordinates")

// absoluteRange is the coordinate space SendInput uses for MOUSEEVENTF_ABSOLUTE.
const absoluteRange = 65535

// Normalize converts a desktop pixel coordinate into SendInput's absolute range.
//
// The mapping divides by the pixel extent rather than extent-1 and then clamps, which is what
// Windows itself does: dividing by extent-1 makes the rightmost column unreachable on some
// resolutions because of truncation.
func Normalize(x, y int32, s Screen) (nx, ny int32, err error) {
	if !s.Valid() {
		return 0, 0, ErrNoScreen
	}
	nx = clamp(x*absoluteRange/s.Width, 0, absoluteRange)
	ny = clamp(y*absoluteRange/s.Height, 0, absoluteRange)
	return nx, ny, nil
}

func clamp(v, lo, hi int32) int32 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Validate rejects an event that cannot be injected.
func (e Event) Validate() error {
	switch e.Type {
	case EventKey:
		if e.VirtualKey == 0 {
			return errors.New("key event has no virtual key code")
		}
	case EventPointer:
		if e.Button != ButtonLeft && e.Button != ButtonMiddle && e.Button != ButtonRight {
			return fmt.Errorf("pointer event has an unknown button %d", e.Button)
		}
	case EventMotion:
		// Coordinates are clamped rather than rejected: a viewer whose surface is slightly
		// out of step with the capture geometry should still be able to point at the edge.
	case EventScroll:
		if e.DX == 0 && e.DY == 0 {
			return errors.New("scroll event has no delta")
		}
	default:
		return fmt.Errorf("unknown event type 0x%02x", uint8(e.Type))
	}
	return nil
}

// WheelDelta is one notch of wheel movement, as Windows defines it.
const WheelDelta = 120

// Extended virtual keys must carry KEYEVENTF_EXTENDEDKEY or Windows treats them as their
// numeric-keypad twins — right Alt becomes left Alt, the arrow cluster becomes the keypad
// arrows, and Insert/Delete/Home/End/PageUp/PageDown stop working as the user expects.
//
// This is the single most common source of "the arrow keys do nothing" in a remote input
// implementation.
func isExtendedKey(vk uint16) bool {
	switch vk {
	case 0x21, 0x22, 0x23, 0x24, // PageUp, PageDown, End, Home
		0x25, 0x26, 0x27, 0x28, // Left, Up, Right, Down
		0x2D, 0x2E, // Insert, Delete
		0x5B, 0x5C, 0x5D, // LWin, RWin, Apps
		0x6F, // Numpad divide
		0x90, // NumLock
		0xA3, // RControl
		0xA5: // RMenu (right Alt)
		return true
	}
	return false
}
