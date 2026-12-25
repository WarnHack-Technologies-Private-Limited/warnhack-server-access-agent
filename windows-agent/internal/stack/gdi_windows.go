//go:build windows

package stack

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
)

// NameGDI identifies the GDI blit candidate.
const NameGDI = "gdi"

// NewGDI builds the GDI capture stack.
//
// It is worth measuring rather than being a token second entry. GDI has properties Desktop
// Duplication does not:
//
//   - It produces a frame on demand, so an idle desktop still yields frames. Duplication returns
//     timeouts instead, which suits an encoder but is awkward for a viewer that just connected.
//   - It does not need exclusive access. Only one client may hold duplication on an output, so a
//     host already running another capture tool leaves DXGI returning
//     DXGI_ERROR_NOT_CURRENTLY_AVAILABLE — this path still works.
//   - It is measured working on this host: the earlier GDI probe captured 858/858 non-black
//     pixels in an RDP-connected session.
//
// The cost is that every frame is a full CPU blit with no dirty-region information and no way to
// distinguish a pointer-only update, so it should lose on CPU. Establishing by how much is the
// point of measuring it.
func NewGDI() capture.Stack {
	return &runner{
		name: NameGDI,
		open: func(cfg capture.Config) (source, error) { return newGDISource() },
	}
}

var (
	modGDI32 = windows.NewLazySystemDLL("gdi32.dll")

	procCreateDCW          = modGDI32.NewProc("CreateDCW")
	procCreateCompatibleDC = modGDI32.NewProc("CreateCompatibleDC")
	procCreateDIBSection   = modGDI32.NewProc("CreateDIBSection")
	procSelectObject       = modGDI32.NewProc("SelectObject")
	procBitBlt             = modGDI32.NewProc("BitBlt")
	procDeleteObject       = modGDI32.NewProc("DeleteObject")
	procDeleteDC           = modGDI32.NewProc("DeleteDC")
	procGetDeviceCaps      = modGDI32.NewProc("GetDeviceCaps")
)

const (
	// HORZRES / VERTRES from the display DC.
	//
	// Read from the DC rather than GetSystemMetrics: measured on Windows Server 2022, session 0
	// reports a phantom resolution through GetSystemMetrics that does not match the desktop, and
	// an agent trusting it captures at the wrong size.
	capsHorzRes = 8
	capsVertRes = 10

	dibRGBColors = 0
	srcCopy      = 0x00CC0020

	// CAPTUREBLT includes layered windows. Without it, anything drawn with transparency is
	// missing from the capture — and it is missing silently, which reads as a rendering bug in
	// the application rather than a capture flag.
	captureBlt = 0x40000000

	biRGB = 0
)

// bitmapInfoHeader mirrors BITMAPINFOHEADER.
type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type gdiSource struct {
	screenDC windows.Handle
	memDC    windows.Handle
	bitmap   windows.Handle
	oldObj   uintptr

	// bits points into the DIB section GDI allocated. Not Go memory, so it is never moved by the
	// garbage collector and can be read directly after each blit.
	bits unsafe.Pointer

	width, height int
	stride        int
}

func newGDISource() (*gdiSource, error) {
	display, err := windows.UTF16PtrFromString("DISPLAY")
	if err != nil {
		return nil, err
	}
	screenDC, _, _ := procCreateDCW.Call(uintptr(unsafe.Pointer(display)), 0, 0, 0)
	if screenDC == 0 {
		// The measured failure on a session with no display surface. Named so the agent knows to
		// run `tscon` rather than retry.
		return nil, fmt.Errorf("%w: CreateDC(\"DISPLAY\") failed", capture.ErrNoDisplaySurface)
	}

	s := &gdiSource{screenDC: windows.Handle(screenDC)}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()

	w, _, _ := procGetDeviceCaps.Call(screenDC, capsHorzRes)
	h, _, _ := procGetDeviceCaps.Call(screenDC, capsVertRes)
	s.width, s.height = int(w), int(h)
	if s.width <= 0 || s.height <= 0 {
		return nil, fmt.Errorf("%w: display DC reports %dx%d", capture.ErrNoDisplaySurface, s.width, s.height)
	}

	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	if memDC == 0 {
		return nil, fmt.Errorf("CreateCompatibleDC failed")
	}
	s.memDC = windows.Handle(memDC)

	// A negative Height requests a top-down DIB. The default is bottom-up, which would deliver
	// every frame vertically flipped — a striking bug that is easy to misattribute to the encoder.
	bi := bitmapInfoHeader{
		Size:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width:       int32(s.width),
		Height:      -int32(s.height),
		Planes:      1,
		BitCount:    32,
		Compression: biRGB,
	}
	var bits unsafe.Pointer
	bitmap, _, _ := procCreateDIBSection.Call(
		uintptr(memDC),
		uintptr(unsafe.Pointer(&bi)),
		uintptr(dibRGBColors),
		uintptr(unsafe.Pointer(&bits)),
		0, // no file mapping
		0,
	)
	if bitmap == 0 || bits == nil {
		return nil, fmt.Errorf("CreateDIBSection for %dx%d failed", s.width, s.height)
	}
	s.bitmap = windows.Handle(bitmap)
	s.bits = bits

	// A 32-bit DIB's rows are 4-byte aligned by construction, so the stride is exactly width*4.
	s.stride = s.width * 4

	s.oldObj, _, _ = procSelectObject.Call(uintptr(memDC), bitmap)

	ok = true
	return s, nil
}

// Next blits the screen into the DIB and copies it out.
//
// timeout is unused: GDI has nothing to wait for. It always produces a frame, which is the
// difference from Desktop Duplication and the reason this candidate is useful on an idle desktop.
func (s *gdiSource) Next(dst []byte, timeout time.Duration) (sourceFrame, error) {
	need := s.height * s.stride
	if len(dst) < need {
		return sourceFrame{}, fmt.Errorf("destination is %d bytes, need %d for %dx%d",
			len(dst), need, s.width, s.height)
	}

	ret, _, err := procBitBlt.Call(
		uintptr(s.memDC), 0, 0, uintptr(s.width), uintptr(s.height),
		uintptr(s.screenDC), 0, 0,
		uintptr(srcCopy|captureBlt),
	)
	capturedAt := time.Now()
	if ret == 0 {
		// The measured symptom of a session with no display surface: "The handle is invalid",
		// from a handle that was valid when it was created.
		return sourceFrame{}, fmt.Errorf("%w: BitBlt failed: %v", capture.ErrNoDisplaySurface, err)
	}

	copy(dst[:need], unsafe.Slice((*byte)(s.bits), need))

	// No dirty rectangles and no pointer-only detection: GDI reports neither, so every frame is
	// a full-frame change. Leaving MouseOnly false is the safe answer — it treats the frame as
	// real content rather than discarding a repaint.
	return sourceFrame{Stride: s.stride, CapturedAt: capturedAt}, nil
}

func (s *gdiSource) BufferSize() int { return s.height * s.stride }

func (s *gdiSource) Info() capture.Info {
	return capture.Info{
		Name:               NameGDI,
		Adapter:            "GDI display DC",
		Output:             "DISPLAY",
		Width:              s.width,
		Height:             s.height,
		DirtyRects:         false,
		AcceleratedCapture: false,
	}
}

func (s *gdiSource) Close() error {
	if s.memDC != 0 && s.oldObj != 0 {
		procSelectObject.Call(uintptr(s.memDC), s.oldObj)
		s.oldObj = 0
	}
	if s.bitmap != 0 {
		procDeleteObject.Call(uintptr(s.bitmap))
		s.bitmap = 0
	}
	if s.memDC != 0 {
		procDeleteDC.Call(uintptr(s.memDC))
		s.memDC = 0
	}
	if s.screenDC != 0 {
		procDeleteDC.Call(uintptr(s.screenDC))
		s.screenDC = 0
	}
	s.bits = nil
	return nil
}
