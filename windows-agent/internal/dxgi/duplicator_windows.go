//go:build windows

package dxgi

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Duplicator is a live Desktop Duplication session on one output that hands back real pixels.
//
// Probe answers "could this work"; Duplicator is the thing that actually captures. It is
// deliberately low-level and Windows-only: turning this into a capture.Stack — pooling, framing,
// pacing, error classification — happens a layer up in internal/stack.
//
// Not safe for concurrent use. One Duplicator belongs to one capture goroutine.
type Duplicator struct {
	device  unsafe.Pointer
	context unsafe.Pointer
	dupl    unsafe.Pointer
	staging unsafe.Pointer

	width, height int
	adapterDesc   string
	outputName    string
	inSystemMem   bool

	// holdingFrame tracks whether a frame is currently acquired. Desktop Duplication permits
	// exactly one outstanding frame, and calling AcquireNextFrame again without releasing
	// returns DXGI_ERROR_INVALID_CALL — which reads like a broken duplication rather than a
	// bookkeeping mistake, so the bookkeeping is explicit.
	holdingFrame bool

	// dirtyScratch is reused across calls so reporting dirty rectangles does not allocate per
	// frame.
	dirtyScratch []byte

	// ptrVisible latches the pointer's last reported visibility, so Next can report only the
	// changes. AcquireNextFrame refreshes PointerPosition only on a mouse update; between
	// updates it is stale, which is why the latch is needed rather than reading it every frame.
	ptrVisible      bool
	ptrVisibleKnown bool

	// shapeScratch is reused across calls so fetching the pointer shape does not allocate per
	// frame. GetFramePointerShape fills it only when the shape actually changes.
	shapeScratch []byte

	// left, top are the output's position on the virtual desktop, from DXGI_OUTPUT_DESC.
	// Physical pixels in a DPI-aware process; see display.EnableDPIAwareness.
	left, top int

	closed bool
}

// Errors from Duplicator are declared in dxgi.go so they are referenceable on any platform.

// Open starts duplicating the first output with an attached desktop.
//
// output selects among attached outputs by index; 0 is the first. Adapters are searched in
// enumeration order, and outputs not attached to the desktop are skipped rather than counted,
// so index 0 always means "the first usable output" regardless of how many phantom outputs the
// host reports.
func Open(output int) (*Duplicator, error) {
	if output < 0 {
		return nil, fmt.Errorf("output index must not be negative, got %d", output)
	}

	var factory unsafe.Pointer
	ret, _, _ := procCreateDXGIFactory1.Call(
		uintptr(unsafe.Pointer(&iidIDXGIFactory1)),
		uintptr(unsafe.Pointer(&factory)),
	)
	if hr := HResult(uint32(ret)); !hr.OK() {
		return nil, fmt.Errorf("CreateDXGIFactory1: %s", hr)
	}
	defer release(factory)

	// firstErr keeps the most informative failure across all adapters. Returning the last one
	// would usually report the least interesting adapter, since software adapters tend to
	// enumerate after real ones.
	var firstErr error
	attached := 0

	for i := 0; ; i++ {
		var adapter unsafe.Pointer
		if hr := comCall(factory, slotFactoryEnumAdapters1, uintptr(i), uintptr(unsafe.Pointer(&adapter))); !hr.OK() {
			break
		}

		d, err, matched := openOnAdapter(adapter, output, &attached)
		release(adapter)

		if d != nil {
			return d, nil
		}
		if matched && err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if firstErr != nil {
		return nil, firstErr
	}
	if attached == 0 {
		return nil, ErrNoOutputs
	}
	return nil, fmt.Errorf("output %d not found; %d attached output(s) available", output, attached)
}

// openOnAdapter tries to duplicate the requested output on one adapter.
//
// matched reports whether the requested index was reached on this adapter, which is what tells
// Open whether err describes the output the caller asked for or an unrelated one.
func openOnAdapter(adapter unsafe.Pointer, want int, attached *int) (d *Duplicator, err error, matched bool) {
	var adapterName string
	var desc dxgiAdapterDesc1
	if hr := comCall(adapter, slotAdapter1GetDesc1, uintptr(unsafe.Pointer(&desc))); hr.OK() {
		adapterName = windows.UTF16ToString(desc.Description[:])
	}

	for j := 0; ; j++ {
		var output unsafe.Pointer
		if hr := comCall(adapter, slotAdapterEnumOutputs, uintptr(j), uintptr(unsafe.Pointer(&output))); !hr.OK() {
			return nil, err, matched
		}

		var od dxgiOutputDesc
		hrDesc := comCall(output, slotOutputGetDesc, uintptr(unsafe.Pointer(&od)))

		// Skip outputs with no desktop attached rather than counting them. A host can report
		// an output that has nothing on it, and counting those would make the index meaningless.
		if !hrDesc.OK() || od.AttachedToDesktop == 0 {
			release(output)
			continue
		}

		idx := *attached
		*attached++
		if idx != want {
			release(output)
			continue
		}
		matched = true

		d, err = duplicateOutput(adapter, output, &od, adapterName)
		release(output)
		return d, err, matched
	}
}

// duplicateOutput builds a Duplicator for one specific output.
func duplicateOutput(adapter, output unsafe.Pointer, od *dxgiOutputDesc, adapterName string) (*Duplicator, error) {
	device, ctx, err := createDeviceWithContext(adapter)
	if err != nil {
		return nil, err
	}

	ok := false
	defer func() {
		if !ok {
			release(ctx)
			release(device)
		}
	}()

	output1, hr := queryInterface(output, &iidIDXGIOutput1)
	if !hr.OK() {
		return nil, fmt.Errorf("this output does not support duplication (no IDXGIOutput1): %s", hr)
	}
	defer release(output1)

	var dupl unsafe.Pointer
	if hr := comCall(output1, slotOutput1DuplicateOutput, uintptr(device), uintptr(unsafe.Pointer(&dupl))); !hr.OK() {
		return nil, classifyDuplicateError(hr)
	}

	d := &Duplicator{
		device:      device,
		context:     ctx,
		dupl:        dupl,
		adapterDesc: adapterName,
		outputName:  windows.UTF16ToString(od.DeviceName[:]),
		left:        int(od.DesktopCoordinates.Left),
		top:         int(od.DesktopCoordinates.Top),
	}

	// Prefer the duplication description's dimensions over the output description's. They agree
	// on a normal host, but the duplication surface is what is actually being copied, so it is
	// the authoritative size.
	var dd dxgiOutduplDesc
	if hr := comCall(dupl, slotDuplGetDesc, uintptr(unsafe.Pointer(&dd))); hr.OK() && dd.ModeDesc.Width > 0 {
		d.width = int(dd.ModeDesc.Width)
		d.height = int(dd.ModeDesc.Height)
		d.inSystemMem = dd.DesktopImageInSystemMemory != 0
	} else {
		d.width = int(od.DesktopCoordinates.Right - od.DesktopCoordinates.Left)
		d.height = int(od.DesktopCoordinates.Bottom - od.DesktopCoordinates.Top)
	}
	if d.width <= 0 || d.height <= 0 {
		release(dupl)
		return nil, fmt.Errorf("duplication reported unusable dimensions %dx%d", d.width, d.height)
	}

	if err := d.createStaging(); err != nil {
		release(dupl)
		return nil, err
	}

	ok = true
	return d, nil
}

// classifyDuplicateError turns DuplicateOutput's HRESULT into an error the agent can act on.
//
// The mapping matters because the three failures need three different responses and the raw
// HRESULT suggests none of them.
func classifyDuplicateError(hr HResult) error {
	const (
		eAccessDenied                   = 0x80070005
		dxgiErrorNotCurrentlyAvailable  = 0x887A0022
		dxgiErrorUnsupported            = 0x887A0004
		dxgiErrorSessionDisconnectedRaw = 0x887A0026
	)
	switch uint32(hr) {
	case eAccessDenied:
		return ErrAccessDenied
	case dxgiErrorNotCurrentlyAvailable:
		return ErrDuplicationBusy
	case dxgiErrorSessionDisconnectedRaw:
		return ErrNoOutputs
	case dxgiErrorUnsupported:
		return fmt.Errorf("desktop duplication is unsupported on this output: %s", hr)
	default:
		return fmt.Errorf("DuplicateOutput: %s", hr)
	}
}

// createStaging allocates the CPU-readable texture every frame is copied into.
//
// One texture, reused for the Duplicator's lifetime. The duplicated desktop texture is
// GPU-resident and cannot be mapped for reading, so this copy is not avoidable on this path —
// it is the main cost of a CPU readback stack.
func (d *Duplicator) createStaging() error {
	desc := d3d11Texture2DDesc{
		Width:          uint32(d.width),
		Height:         uint32(d.height),
		MipLevels:      1,
		ArraySize:      1,
		Format:         dxgiFormatB8G8R8A8Unorm,
		SampleDescCnt:  1,
		Usage:          d3d11UsageStaging,
		CPUAccessFlags: d3d11CPUAccessRead,
	}
	var tex unsafe.Pointer
	hr := comCall(d.device, slotDeviceCreateTexture2D,
		uintptr(unsafe.Pointer(&desc)),
		0, // no initial data
		uintptr(unsafe.Pointer(&tex)),
	)
	if !hr.OK() {
		return fmt.Errorf("CreateTexture2D for a %dx%d staging surface: %s", d.width, d.height, hr)
	}
	d.staging = tex
	return nil
}

// Size returns the captured surface's dimensions.
func (d *Duplicator) Size() (width, height int) { return d.width, d.height }

// Origin returns the output's top-left corner on the virtual desktop.
func (d *Duplicator) Origin() (left, top int) { return d.left, d.top }

// Adapter returns the adapter description, e.g. "Microsoft Basic Render Driver".
func (d *Duplicator) Adapter() string { return d.adapterDesc }

// Output returns the output device name, e.g. `\\.\DISPLAY1`.
func (d *Duplicator) Output() string { return d.outputName }

// InSystemMemory reports DXGI's DesktopImageInSystemMemory flag. When set, the desktop image
// already lives in system memory and MapDesktopSurface could avoid the staging copy — a possible
// optimisation, not taken here because it is only available on some configurations and the
// fallback would still need testing.
func (d *Duplicator) InSystemMemory() bool { return d.inSystemMem }

// Frame is one readback result. Pixels aliases the Duplicator's staging buffer copy target
// supplied by the caller, so it is valid until the caller reuses that buffer.
//
// Frame and Rect are declared in dxgi.go so they compile on any platform.

// Next acquires the next changed frame and copies it into dst.
//
// dst must be at least Stride*Height bytes; use BufferSize for a bound that always suffices.
// Returns ErrTimeout when the desktop has not changed, which is the normal idle case and not an
// error condition — the caller loops.
//
// The returned Frame's Stride describes dst's layout, which is NOT Width*4.
func (d *Duplicator) Next(dst []byte, timeout time.Duration) (Frame, error) {
	if d.closed {
		return Frame{}, errors.New("duplicator is closed")
	}

	// Exactly one frame may be outstanding. Releasing here rather than after the copy keeps the
	// invariant true even if a previous call returned an error partway through.
	if d.holdingFrame {
		comCall(d.dupl, slotDuplReleaseFrame)
		d.holdingFrame = false
	}

	ms := uint32(timeout / time.Millisecond)
	var info dxgiOutduplFrameInfo
	var resource unsafe.Pointer

	hr := comCall(d.dupl, slotDuplAcquireNextFrame,
		uintptr(ms),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&resource)),
	)
	switch {
	case hr.IsTimeout():
		return Frame{}, ErrTimeout
	case hr.IsAccessLost():
		return Frame{}, ErrAccessLost
	case !hr.OK():
		return Frame{}, fmt.Errorf("AcquireNextFrame: %s", hr)
	}
	d.holdingFrame = true
	capturedAt := time.Now()
	defer release(resource)

	f := Frame{
		CapturedAt:        capturedAt,
		AccumulatedFrames: info.AccumulatedFrames,
	}

	// LastPresentTime == 0 means the desktop image did not change; only the pointer moved.
	// There is still no new image to copy, so report it and let the caller decide.
	if info.LastPresentTime == 0 {
		f.MouseOnly = true
	}

	// The pointer is reported separately from the image: Desktop Duplication never draws the
	// hardware cursor into the frame. We forward two things to the viewer, which renders its own
	// cursor locally — a visibility change (so it can hide the cursor when the host hides it,
	// e.g. during fullscreen video) and a new shape (so the local cursor looks right).
	if info.LastMouseUpdateTime != 0 {
		vis := info.PointerPosition.Visible != 0
		if !d.ptrVisibleKnown || vis != d.ptrVisible {
			f.CursorVisibleChanged = true
			f.CursorVisible = vis
		}
		d.ptrVisible = vis
		d.ptrVisibleKnown = true
	}
	if info.PointerShapeBufferSize > 0 {
		f.CursorShape = d.fetchPointerShape(info.PointerShapeBufferSize)
	}

	tex, qhr := queryInterface(resource, &iidID3D11Texture2D)
	if !qhr.OK() {
		return f, fmt.Errorf("the acquired frame is not an ID3D11Texture2D: %s", qhr)
	}
	defer release(tex)

	// If the desktop mode changed under us the staging texture is the wrong size. Copying
	// mismatched textures silently produces nothing on some drivers, so check rather than trust.
	var td d3d11Texture2DDesc
	comCallVoid(tex, slotTexture2DGetDesc, uintptr(unsafe.Pointer(&td)))
	if int(td.Width) != d.width || int(td.Height) != d.height {
		return f, fmt.Errorf("%w: surface is now %dx%d, staging is %dx%d",
			ErrAccessLost, td.Width, td.Height, d.width, d.height)
	}

	comCallVoid(d.context, slotContextCopyResource, uintptr(d.staging), uintptr(tex))

	var mapped d3d11MappedSubresource
	if hr := comCall(d.context, slotContextMap,
		uintptr(d.staging),
		0, // subresource
		uintptr(d3d11MapRead),
		0, // flags
		uintptr(unsafe.Pointer(&mapped)),
	); !hr.OK() {
		return f, fmt.Errorf("Map staging texture: %s", hr)
	}

	stride := int(mapped.RowPitch)
	f.Stride = stride
	need := (d.height-1)*stride + d.width*4
	if len(dst) < need {
		comCallVoid(d.context, slotContextUnmap, uintptr(d.staging), 0)
		return f, fmt.Errorf("destination buffer is %d bytes, need %d for %dx%d at row pitch %d",
			len(dst), need, d.width, d.height, stride)
	}

	// One bulk copy. unsafe.Slice over the mapped pages, bounded by what the rows actually
	// occupy, so the final row's padding is never read — that padding may not be mapped.
	src := unsafe.Slice((*byte)(mapped.PData), need)
	copy(dst[:need], src)

	comCallVoid(d.context, slotContextUnmap, uintptr(d.staging), 0)

	if info.TotalMetadataBufferSize > 0 {
		f.Dirty = d.readDirtyRects(info.TotalMetadataBufferSize)
	}
	return f, nil
}

// BufferSize returns a destination size that is always large enough for Next.
//
// The real row pitch is only known once a frame is mapped, so this over-allocates to the next
// 256-byte boundary — comfortably above any alignment a driver has been observed to use.
func (d *Duplicator) BufferSize() int {
	stride := (d.width*4 + 255) / 256 * 256
	return stride * d.height
}

// readDirtyRects fetches the changed regions for the frame currently held.
//
// Failure here is not fatal: an empty result means "assume the whole frame changed", which is
// correct, just less efficient. Bandwidth is not worth an aborted frame.
func (d *Duplicator) readDirtyRects(metadataSize uint32) []Rect {
	if cap(d.dirtyScratch) < int(metadataSize) {
		d.dirtyScratch = make([]byte, metadataSize)
	}
	buf := d.dirtyScratch[:metadataSize]

	var required uint32
	if hr := comCall(d.dupl, slotDuplGetFrameDirtyRects,
		uintptr(metadataSize),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&required)),
	); !hr.OK() {
		return nil
	}

	n := int(required) / int(unsafe.Sizeof(rect{}))
	if n <= 0 {
		return nil
	}
	rects := unsafe.Slice((*rect)(unsafe.Pointer(&buf[0])), n)

	out := make([]Rect, 0, n)
	for _, r := range rects {
		if r.Right <= r.Left || r.Bottom <= r.Top {
			continue
		}
		out = append(out, Rect{
			X:      int(r.Left),
			Y:      int(r.Top),
			Width:  int(r.Right - r.Left),
			Height: int(r.Bottom - r.Top),
		})
	}
	return out
}

// fetchPointerShape reads the current pointer bitmap and converts it to RGBA.
//
// Called only when AcquireNextFrame reported PointerShapeBufferSize > 0, i.e. the shape actually
// changed. A failure returns nil: a missing cursor shape is a cosmetic loss, never a reason to
// fault the capture.
func (d *Duplicator) fetchPointerShape(bufSize uint32) *CursorShape {
	if cap(d.shapeScratch) < int(bufSize) {
		d.shapeScratch = make([]byte, bufSize)
	}
	buf := d.shapeScratch[:bufSize]

	var info dxgiOutduplPointerShapeInfo
	var required uint32
	hr := comCall(d.dupl, slotDuplGetFramePointerShape,
		uintptr(bufSize),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&required)),
		uintptr(unsafe.Pointer(&info)),
	)
	if !hr.OK() {
		return nil
	}
	return decodeCursorShape(
		info.Type,
		int(info.Width), int(info.Height), int(info.Pitch),
		int(info.HotSpotX), int(info.HotSpotY),
		buf[:required],
	)
}

// Close releases everything. Idempotent.
func (d *Duplicator) Close() error {
	if d.closed {
		return nil
	}
	d.closed = true

	if d.holdingFrame {
		comCall(d.dupl, slotDuplReleaseFrame)
		d.holdingFrame = false
	}
	release(d.staging)
	release(d.dupl)
	release(d.context)
	release(d.device)
	d.staging, d.dupl, d.context, d.device = nil, nil, nil, nil
	return nil
}

// createDeviceWithContext makes a D3D11 device and keeps its immediate context.
//
// Probe's createDevice discards the context because it never copies anything. Readback needs it:
// CopyResource, Map and Unmap are all context methods.
func createDeviceWithContext(adapter unsafe.Pointer) (device, ctx unsafe.Pointer, err error) {
	levels := []uint32{d3dFeatureLevel11_0, d3dFeatureLevel10_1, d3dFeatureLevel10_0, d3dFeatureLevel9_1}
	var chosenLevel uint32

	// DriverType must be UNKNOWN when an adapter is supplied; passing HARDWARE alongside one
	// returns E_INVALIDARG.
	ret, _, _ := procD3D11CreateDevice.Call(
		uintptr(adapter),
		uintptr(d3dDriverTypeUnknown),
		0, // Software module
		0, // Flags
		uintptr(unsafe.Pointer(&levels[0])),
		uintptr(len(levels)),
		uintptr(d3d11SDKVersion),
		uintptr(unsafe.Pointer(&device)),
		uintptr(unsafe.Pointer(&chosenLevel)),
		uintptr(unsafe.Pointer(&ctx)),
	)
	if hr := HResult(uint32(ret)); !hr.OK() {
		return nil, nil, fmt.Errorf("D3D11CreateDevice: %s", hr)
	}
	return device, ctx, nil
}

// AttachedOutputCount returns how many outputs currently have a desktop attached, across all
// adapters — i.e. how many monitors Open can address by index. It creates no device and acquires
// no frame, so it is cheap enough to call once per capture epoch.
//
// A failure to enumerate returns 1: a monitor picker that cannot read the count should offer the
// single display the session is already showing, not zero.
func AttachedOutputCount() int {
	var factory unsafe.Pointer
	ret, _, _ := procCreateDXGIFactory1.Call(
		uintptr(unsafe.Pointer(&iidIDXGIFactory1)),
		uintptr(unsafe.Pointer(&factory)),
	)
	if hr := HResult(uint32(ret)); !hr.OK() {
		return 1
	}
	defer release(factory)

	count := 0
	for i := 0; ; i++ {
		var adapter unsafe.Pointer
		if hr := comCall(factory, slotFactoryEnumAdapters1, uintptr(i), uintptr(unsafe.Pointer(&adapter))); !hr.OK() {
			break
		}
		for j := 0; ; j++ {
			var output unsafe.Pointer
			if hr := comCall(adapter, slotAdapterEnumOutputs, uintptr(j), uintptr(unsafe.Pointer(&output))); !hr.OK() {
				break
			}
			var od dxgiOutputDesc
			if hr := comCall(output, slotOutputGetDesc, uintptr(unsafe.Pointer(&od))); hr.OK() && od.AttachedToDesktop != 0 {
				count++
			}
			release(output)
		}
		release(adapter)
	}
	if count <= 0 {
		return 1
	}
	return count
}
