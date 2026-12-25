// Package capture defines the desktop capture interface and the types crossing it.
//
// There is more than one way to capture a Windows desktop, and no single one works on every
// host. Everything above this package is written against the Stack interface.
//
// This file is platform-independent on purpose: the types, the validation and the pixel-format
// arithmetic are the parts most worth testing, and they are testable on any host. The Windows
// syscalls live in the implementation packages.
package capture

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Rect is a rectangle in framebuffer coordinates, origin top-left.
type Rect struct {
	X, Y, Width, Height int
}

// Empty reports whether the rectangle covers no pixels.
func (r Rect) Empty() bool { return r.Width <= 0 || r.Height <= 0 }

// Frame is one captured desktop image in BGRA.
//
// BGRA rather than RGBA because that is what both DXGI Desktop Duplication and GDI hand back on
// Windows; converting here would cost a full pass over every frame to suit nothing.
type Frame struct {
	// Pixels is BGRA, 4 bytes per pixel, Height rows of Stride bytes.
	//
	// Only the first Width*4 bytes of each row are image data. Read it as a flat
	// Width*Height*4 buffer and the image shears — see Stride.
	Pixels []byte

	Width, Height int

	// Stride is the byte offset between the start of consecutive rows.
	//
	// It is NOT always Width*4. A D3D11 staging texture reports its own row pitch, padded for
	// alignment, and a 1366-pixel-wide desktop is a good way to discover this the hard way. It
	// is part of the interface rather than hidden because the encoder needs it to hand the
	// buffer to Media Foundation without a repacking copy.
	Stride int

	// CapturedAt is when the frame left the compositor, as close to that moment as the API
	// allows. It travels with the frame all the way to the encoder so glass-to-glass latency is
	// attributed to the stage that actually spent the time, rather than inferred.
	CapturedAt time.Time

	// Dirty lists the regions that changed since the previous frame. Empty means treat the
	// whole frame as changed, which is also what the first frame after a keyframe request
	// reports.
	Dirty []Rect

	// Sequence counts frames from the start of the stack, so a consumer can detect drops
	// rather than silently encoding a gap.
	Sequence uint64

	// Cursor carries a pointer update (a visibility change, a new shape, or both) to forward to
	// the viewer. Nil on the vast majority of frames. CursorOnly marks a frame that exists only
	// to carry this — its pixel buffer is stale and must not be encoded.
	Cursor     *CursorUpdate
	CursorOnly bool

	release func()
}

// CursorUpdate is a pointer change to send to the viewer, which renders its own cursor.
//
// VisibleValid distinguishes "visibility unchanged" from "now hidden": a zero Visible with
// VisibleValid false means this update carries only a shape. Shape is nil unless the pointer
// bitmap changed. The viewer draws the cursor itself, at the true local pointer position, so no
// position travels — only what it looks like and whether it shows.
type CursorUpdate struct {
	VisibleValid bool
	Visible      bool

	Shape *CursorShape
}

// CursorShape is a pointer bitmap and its hotspot, ready for the viewer's CSS cursor.
//
// RGBA is straight (non-premultiplied) R,G,B,A, Width*Height*4 bytes, no row padding.
type CursorShape struct {
	Width, Height int
	HotX, HotY    int
	RGBA          []byte
}

// Release returns the frame's buffer to the stack that produced it.
//
// Callers MUST call this once they are done with Pixels. At 1080p30 a frame is about 8 MB and
// the stream is roughly 250 MB/s; allocating that per frame would spend most of the
// CPU time in the garbage collector rather than on encoding. After Release the contents of Pixels may be overwritten at any time.
//
// Safe to call on a zero Frame and safe to call more than once.
func (f *Frame) Release() {
	if f.release != nil {
		r := f.release
		f.release = nil
		r()
	}
}

// NewFrame builds a Frame with a release hook. For implementations of Stack; the release
// function is unexported so only the producing package can install one.
func NewFrame(pixels []byte, width, height, stride int, capturedAt time.Time, seq uint64, dirty []Rect, release func()) Frame {
	return Frame{
		Pixels:     pixels,
		Width:      width,
		Height:     height,
		Stride:     stride,
		CapturedAt: capturedAt,
		Sequence:   seq,
		Dirty:      dirty,
		release:    release,
	}
}

// Row returns row y of the frame, Width*4 bytes of BGRA, excluding any stride padding.
func (f Frame) Row(y int) ([]byte, error) {
	if y < 0 || y >= f.Height {
		return nil, fmt.Errorf("row %d out of range for height %d", y, f.Height)
	}
	start := y * f.Stride
	end := start + f.Width*4
	if end > len(f.Pixels) {
		return nil, fmt.Errorf("row %d needs bytes [%d:%d] but the buffer is %d; stride %d is probably wrong",
			y, start, end, len(f.Pixels), f.Stride)
	}
	return f.Pixels[start:end], nil
}

// Validate checks the frame is self-consistent.
//
// Worth doing at the boundary because the failure it catches — a stride that does not match the
// buffer — shows up downstream as a sheared or garbage image, which looks like an encoder bug.
func (f Frame) Validate() error {
	if f.Width <= 0 || f.Height <= 0 {
		return fmt.Errorf("frame has non-positive dimensions %dx%d", f.Width, f.Height)
	}
	if f.Stride < f.Width*4 {
		return fmt.Errorf("stride %d is smaller than one row of %d BGRA pixels (%d bytes)",
			f.Stride, f.Width, f.Width*4)
	}
	// The last row need not carry its stride padding, so require rows only up to the image
	// data of the final row.
	need := (f.Height-1)*f.Stride + f.Width*4
	if len(f.Pixels) < need {
		return fmt.Errorf("buffer is %d bytes, need at least %d for %dx%d at stride %d",
			len(f.Pixels), need, f.Width, f.Height, f.Stride)
	}
	return nil
}

// Config configures a capture stack.
type Config struct {
	// Output selects a monitor by index. 0 is the primary. Multi-monitor is not in this
	// release, but selecting explicitly avoids "whichever came back first" behaviour.
	Output int

	// FPS is the target capture rate. The stack must not exceed it; it may fall short when the
	// desktop is idle, because Desktop Duplication only produces a frame when something
	// changes.
	FPS int

	// IdleTimeout bounds how long the stack waits for a changed frame before emitting nothing
	// and looping. It exists so Close and context cancellation stay responsive on an idle
	// desktop rather than blocking in AcquireNextFrame.
	IdleTimeout time.Duration

	// WantDirtyRects asks the stack to report changed regions. A stack that cannot is still
	// valid; it reports whole frames and Info.DirtyRects is false.
	WantDirtyRects bool
}

// Capture rate bounds. The lower bound is what makes a session feel alive at all; the upper
// bound is where the latency budget stops being achievable on a CPU encode path.
const (
	MinFPS = 1
	MaxFPS = 60

	// DefaultIdleTimeout is short enough that Close is not perceptibly delayed and long enough
	// that an idle desktop is not a busy loop.
	DefaultIdleTimeout = 100 * time.Millisecond
)

// Validate rejects configurations a stack cannot honour, and fills in defaults.
func (c *Config) Validate() error {
	if c.Output < 0 {
		return fmt.Errorf("output index must not be negative, got %d", c.Output)
	}
	if c.FPS == 0 {
		c.FPS = 30
	}
	if c.FPS < MinFPS || c.FPS > MaxFPS {
		return fmt.Errorf("fps %d is outside the supported range %d-%d", c.FPS, MinFPS, MaxFPS)
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.IdleTimeout < 0 {
		return fmt.Errorf("idle timeout must not be negative, got %s", c.IdleTimeout)
	}
	return nil
}

// FrameInterval is the target gap between frames.
func (c Config) FrameInterval() time.Duration {
	if c.FPS <= 0 {
		return 0
	}
	return time.Second / time.Duration(c.FPS)
}

// Info describes a stack, for comparisons and for support.
type Info struct {
	// Name identifies the stack, e.g. "dxgi". Used in metrics and logs, so it is stable.
	Name string

	// Adapter and Output name what is being captured, e.g. "Microsoft Basic Render Driver" and
	// `\\.\DISPLAY1`. On a host reporting a surprising resolution, this is the first thing to
	// check.
	Adapter string
	Output  string

	// Width and Height are the captured surface's real dimensions.
	//
	// Do not take these from GetSystemMetrics: measured on Windows Server 2022, session 0
	// reports a phantom resolution that does not match the desktop, and an agent trusting it
	// encodes at the wrong size.
	Width, Height int

	// DesktopX and DesktopY are the captured output's top-left corner in virtual-desktop
	// coordinates. Zero for the primary display, which Windows always places at the origin;
	// non-zero when a secondary monitor is captured. Input injection needs it, because the
	// viewer's pointer coordinates are relative to the captured surface while SendInput's
	// absolute space spans the whole virtual desktop.
	DesktopX, DesktopY int

	// DisplayCount is how many monitors the host has attached, so the viewer can offer a
	// picker. The capture is of a single output (Config.Output); this is the total available,
	// not the number captured. Zero or one means a single-monitor host.
	DisplayCount int

	// DirtyRects reports whether this stack supplies changed regions.
	DirtyRects bool

	// AcceleratedCapture reports whether frames come from the GPU compositor (Desktop
	// Duplication) rather than a CPU blit (GDI).
	AcceleratedCapture bool
}

func (i Info) String() string {
	return fmt.Sprintf("%s: %dx%d on %s via %s (dirty-rects=%t accelerated-capture=%t)",
		i.Name, i.Width, i.Height, i.Output, i.Adapter, i.DirtyRects, i.AcceleratedCapture)
}

// Stack is a desktop capture source.
//
// Lifecycle: Start once, read Frames until it closes, then Close. A Stack is not restartable —
// the reasons it stops are a desktop switch or a lost display surface, and both need a fresh
// stack rather than a resumed one.
type Stack interface {
	// Start begins capturing. Returns before the first frame arrives.
	Start(ctx context.Context, cfg Config) error

	// Frames delivers captured frames. Closed when capture ends, after which Err explains why.
	//
	// The channel is small and the producer drops the oldest frame rather than blocking: a slow
	// consumer must cost latency, not backpressure onto the compositor.
	Frames() <-chan Frame

	// Err returns why capture ended, or nil if it ended cleanly through context cancellation
	// or Close. Read it after Frames closes — a closed channel alone cannot distinguish a
	// clean stop from a lost display.
	Err() error

	// Close stops capture and releases resources. Idempotent.
	Close() error

	// Describe reports what is being captured. Valid only after Start.
	Describe() Info
}

// Errors a Stack returns from Start or reports through Err.
//
// These are distinguished because the agent's response differs for each, and the underlying
// HRESULTs do not make the distinction obvious.
var (
	// ErrNoDisplaySurface means the session has no framebuffer to capture: DXGI enumerates zero
	// outputs. Measured cause is a session whose RDP client disconnected, or session 0. The
	// remedy is `tscon <id> /dest:console`, not a retry.
	ErrNoDisplaySurface = errors.New("the session has no attached display surface")

	// ErrWrongDesktop means the process is attached to a desktop that is not receiving input,
	// which surfaces as E_ACCESSDENIED from DuplicateOutput. Measured pre-logon: capturing
	// works on `winsta0\Winlogon` and is refused on `winsta0\default`.
	//
	// The remedy is to relaunch the helper on the other desktop. Distinguished from a genuine
	// permission problem because retrying as-is never succeeds — a process cannot change its
	// desktop once created.
	ErrWrongDesktop = errors.New("attached to a desktop that is not receiving input")

	// ErrDesktopSwitched means the desktop changed under a running stack — a logon, a lock, or
	// any UAC prompt. The helper must be relaunched on the new desktop.
	ErrDesktopSwitched = errors.New("the input desktop changed")

	// ErrDuplicationBusy means another process already holds Desktop Duplication on this
	// output. Only one client may. Unlike the others this can succeed on retry, once whatever
	// holds it lets go.
	ErrDuplicationBusy = errors.New("another process already holds desktop duplication on this output")

	// ErrUnsupported means the stack cannot run on this host at all, e.g. no capable adapter.
	// A candidate returning this is left out rather than recorded
	// as a failure.
	ErrUnsupported = errors.New("this capture stack is not supported on this host")
)
