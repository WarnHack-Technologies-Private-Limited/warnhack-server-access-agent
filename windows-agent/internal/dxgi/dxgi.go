// Package dxgi wraps DXGI Desktop Duplication, the capture path the agent uses.
//
// This file holds the platform-independent types so the package's shape is visible, and
// callers typecheck, on any OS. The syscalls live in duplicate_windows.go; the
// non-Windows build returns an error rather than a stub result.
package dxgi

import (
	"errors"
	"time"
)

// AdapterInfo describes a display adapter and what happened when duplication was tried.
type AdapterInfo struct {
	Index       int
	Description string
	VendorID    uint32
	VideoMemMB  uint64
	// Software marks the WARP or Basic Render Driver case. A software adapter also
	// implies no hardware encoder, which is what the specification needs to record.
	Software bool
	Outputs  []OutputInfo
	// Err is set when a D3D11 device could not be created on this adapter, in which case
	// Outputs is empty and no duplication was attempted.
	Err string
}

// OutputInfo describes one output and the result of trying to duplicate it.
type OutputInfo struct {
	Index             int
	DeviceName        string
	AttachedToDesktop bool
	Width, Height     int32

	// DuplicateResult is the HRESULT from IDXGIOutput1::DuplicateOutput. This is where
	// the headless case shows up, as DXGI_ERROR_SESSION_DISCONNECTED.
	DuplicateResult HResult

	// FrameWidth, FrameHeight and InSystemMemory come from DXGI_OUTDUPL_DESC and are only
	// meaningful once DuplicateResult is S_OK. InSystemMemory true means DXGI is keeping
	// the desktop image in system memory rather than VRAM, which happens on software
	// adapters and costs a copy.
	FrameWidth, FrameHeight uint32
	InSystemMemory          bool

	// AcquireResult is the HRESULT from the last AcquireNextFrame attempt. A timeout here
	// is normal on a static desktop and does not indicate failure.
	AcquireResult HResult
	FrameAcquired bool

	// AccumulatedFrames and LastPresentTime come from DXGI_OUTDUPL_FRAME_INFO.
	// AccumulatedFrames of 0 with LastPresentTime of 0 means only the mouse pointer moved,
	// not the desktop — worth distinguishing when judging whether capture really works.
	AccumulatedFrames uint32
	LastPresentTime   int64
}

// Errors from Duplicator that a caller must tell apart. internal/stack maps these onto the
// capture package's equivalents.
//
// Declared here rather than in the Windows file so callers on any platform can reference them
// and so the mapping in internal/stack typechecks on the Linux CI runner.
var (
	// ErrNoOutputs means no adapter exposed an output to duplicate. Measured cause on a cloud
	// host: the session has no attached display surface, so there is no output object at all —
	// DXGI does not report DXGI_ERROR_SESSION_DISCONNECTED, it simply enumerates nothing.
	ErrNoOutputs = errors.New("no DXGI output with an attached desktop")

	// ErrAccessDenied is E_ACCESSDENIED from DuplicateOutput. Measured cause: the process is
	// attached to a desktop that is not receiving input, e.g. winsta0\default before anybody
	// has logged on. Retrying cannot help — a process cannot change desktop — so the helper
	// must be relaunched on the other desktop.
	ErrAccessDenied = errors.New("duplication refused; this process is on a desktop that is not receiving input")

	// ErrDuplicationBusy is DXGI_ERROR_NOT_CURRENTLY_AVAILABLE: another client already holds
	// duplication on this output. Only one may. Unlike the others this can succeed later.
	ErrDuplicationBusy = errors.New("another process already holds desktop duplication on this output")

	// ErrAccessLost is DXGI_ERROR_ACCESS_LOST: the desktop switched, the mode changed, or the
	// session was disconnected under a running duplication. The Duplicator must be rebuilt.
	ErrAccessLost = errors.New("desktop duplication access lost; the desktop or display mode changed")

	// ErrTimeout means the desktop did not change within the timeout. Not a failure: Desktop
	// Duplication only produces a frame when something moves, so an idle desktop times out
	// indefinitely and correctly.
	ErrTimeout = errors.New("no new frame within the timeout")
)

// Frame is one readback result. It describes the layout of the caller's destination buffer
// rather than owning pixels itself.
type Frame struct {
	// Stride is the staging texture's row pitch, which is padded and generally larger than
	// Width*4. Reading the buffer as Width*4 per row shears the image.
	Stride int

	// CapturedAt is taken immediately after AcquireNextFrame returns, which is the closest this
	// API gets to when the compositor produced the pixels.
	CapturedAt time.Time

	// AccumulatedFrames is how many desktop updates coalesced into this one frame. Greater than
	// 1 means the capture loop fell behind the compositor.
	AccumulatedFrames uint32

	// Dirty lists changed regions, in framebuffer coordinates. Empty means treat the whole frame
	// as changed.
	Dirty []Rect

	// MouseOnly is true when the only thing that changed was the pointer position, so the
	// desktop image is unchanged.
	MouseOnly bool

	// CursorVisibleChanged is set when the pointer's visibility on this output flipped since
	// the previous frame. The viewer draws its own cursor, so the agent sends it only the
	// visibility transitions, not a position every frame.
	CursorVisibleChanged bool
	// CursorVisible is the pointer's current visibility, meaningful when CursorVisibleChanged.
	CursorVisible bool

	// CursorShape is non-nil only on the frames where Desktop Duplication reported a new pointer
	// bitmap (a shape change — arrow to I-beam, say), which is infrequent. The viewer applies it
	// as its CSS cursor so the local pointer takes the right shape.
	CursorShape *CursorShape
}

// Rect is a changed region.
type Rect struct{ X, Y, Width, Height int }

// Duplicated reports whether duplication itself succeeded on this output, regardless of
// whether a frame had arrived yet.
func (o OutputInfo) Duplicated() bool { return o.DuplicateResult.OK() }
