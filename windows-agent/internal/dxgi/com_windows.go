//go:build windows

// Package dxgi wraps DXGI Desktop Duplication, the capture path the agent uses.
//
// Written against the COM ABI directly through syscall rather than cgo. That is a
// deliberate choice with a release-pipeline consequence: cgo would mean the Linux CI
// runner can no longer cross-compile the agent, and `scripts/build.sh` would need
// a Windows build agent. Keeping this cgo-free preserves the existing pipeline.
//
// COM calling convention: an interface pointer points at a vtable pointer, and each method
// is a slot in that vtable. Slot indices below are derived from the interface inheritance
// chain and are commented with it, because an off-by-one calls the wrong method and fails
// in a way that looks like a driver bug.
//
// Interface handles are carried as unsafe.Pointer rather than uintptr, and converted to
// uintptr only inside a syscall argument list. That is the only conversion direction the
// unsafe package documents as safe, and it keeps `go vet` quiet for a real reason rather
// than by suppression.
package dxgi

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// HRESULT values this package distinguishes.
//
// DXGI_ERROR_SESSION_DISCONNECTED is the important one: it is how Desktop Duplication
// reports that the session has no attached display, which is exactly the headless case.
const (
	sOK = 0

	eAccessDenied = 0x80070005
	eInvalidArg   = 0x80070057

	dxgiErrorNotFound              = 0x887A0002
	dxgiErrorUnsupported           = 0x887A0004
	dxgiErrorDeviceRemoved         = 0x887A0005
	dxgiErrorNotCurrentlyAvailable = 0x887A0022
	dxgiErrorAccessLost            = 0x887A0026
	dxgiErrorWaitTimeout           = 0x887A0027
	dxgiErrorAccessDenied          = 0x887A002B
	dxgiErrorSessionDisconnected   = 0x887A0200
)

// HResult is a COM status code with a readable name.
type HResult uint32

// OK reports success.
func (h HResult) OK() bool { return uint32(h) == sOK }

func (h HResult) Error() string { return h.String() }

// String names the codes that mean something specific for Desktop Duplication, so a
// failure report says why rather than printing a bare hex number.
func (h HResult) String() string {
	switch uint32(h) {
	case sOK:
		return "S_OK"
	case eAccessDenied:
		return "E_ACCESSDENIED (0x80070005) — not permitted; typically the wrong session or desktop"
	case eInvalidArg:
		return "E_INVALIDARG (0x80070057)"
	case dxgiErrorNotFound:
		return "DXGI_ERROR_NOT_FOUND (0x887A0002) — no such adapter or output"
	case dxgiErrorUnsupported:
		return "DXGI_ERROR_UNSUPPORTED (0x887A0004) — this adapter or output cannot be duplicated"
	case dxgiErrorDeviceRemoved:
		return "DXGI_ERROR_DEVICE_REMOVED (0x887A0005)"
	case dxgiErrorNotCurrentlyAvailable:
		return "DXGI_ERROR_NOT_CURRENTLY_AVAILABLE (0x887A0022) — unavailable right now; often another process holds the duplication"
	case dxgiErrorAccessLost:
		return "DXGI_ERROR_ACCESS_LOST (0x887A0026) — desktop switch or mode change; re-create the duplication"
	case dxgiErrorWaitTimeout:
		return "DXGI_ERROR_WAIT_TIMEOUT (0x887A0027) — no new frame within the timeout; normal on an idle desktop"
	case dxgiErrorAccessDenied:
		return "DXGI_ERROR_ACCESS_DENIED (0x887A002B)"
	case dxgiErrorSessionDisconnected:
		return "DXGI_ERROR_SESSION_DISCONNECTED (0x887A0200) — the session has no attached display"
	default:
		return fmt.Sprintf("HRESULT 0x%08X", uint32(h))
	}
}

// IsSessionDisconnected reports the headless case: the session exists but has no display
// surface. Distinguishing it matters because the remedy is a virtual display, not a retry.
func (h HResult) IsSessionDisconnected() bool { return uint32(h) == dxgiErrorSessionDisconnected }

// IsTimeout reports "no new frame yet", normal on a static desktop and not a failure —
// The agent sends no unchanged frames anyway.
func (h HResult) IsTimeout() bool { return uint32(h) == dxgiErrorWaitTimeout }

// IsAccessLost reports that the duplication must be re-created: a desktop switch, a mode
// change, or a UAC prompt appearing. The capture stack
// is started again in that case, and the session goes on.
func (h HResult) IsAccessLost() bool {
	return uint32(h) == dxgiErrorAccessLost || uint32(h) == dxgiErrorDeviceRemoved
}

// ─── COM plumbing ────────────────────────────────────────────────────────────

// comCall invokes vtable slot `slot` on the interface at `this`.
//
// The vtable is read as a large fixed array so indexing is bounds-checked rather than
// pointer arithmetic. No interface used here has more than a few dozen methods.
func comCall(this unsafe.Pointer, slot int, args ...uintptr) HResult {
	if this == nil {
		return HResult(eInvalidArg)
	}
	vtbl := *(**[64]uintptr)(this)
	fn := vtbl[slot]

	all := make([]uintptr, 0, len(args)+1)
	all = append(all, uintptr(this)) // COM methods take the interface pointer first
	all = append(all, args...)

	ret, _, _ := syscall.SyscallN(fn, all...)
	return HResult(uint32(ret))
}

// IUnknown slots, shared by every COM interface.
const (
	slotQueryInterface = 0
	slotAddRef         = 1
	slotRelease        = 2
)

// release drops a reference. Safe on nil so cleanup paths need no guards.
func release(this unsafe.Pointer) {
	if this != nil {
		comCall(this, slotRelease)
	}
}

// queryInterface asks an object for another interface.
func queryInterface(this unsafe.Pointer, iid *windows.GUID) (unsafe.Pointer, HResult) {
	var out unsafe.Pointer
	hr := comCall(this, slotQueryInterface,
		uintptr(unsafe.Pointer(iid)),
		uintptr(unsafe.Pointer(&out)),
	)
	return out, hr
}

// Interface identifiers.
var (
	iidIDXGIDevice   = windows.GUID{Data1: 0x54ec77fa, Data2: 0x1377, Data3: 0x44e6, Data4: [8]byte{0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c}}
	iidIDXGIOutput1  = windows.GUID{Data1: 0x00cddea8, Data2: 0x939b, Data3: 0x4b83, Data4: [8]byte{0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc}}
	iidIDXGIFactory1 = windows.GUID{Data1: 0x770aae78, Data2: 0xf26f, Data3: 0x4dba, Data4: [8]byte{0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}}
)

// ─── vtable slot indices ─────────────────────────────────────────────────────
//
// Each chain is written out so the arithmetic is checkable. IUnknown contributes 3 slots,
// IDXGIObject contributes 4 (SetPrivateData, SetPrivateDataInterface, GetPrivateData,
// GetParent), so every IDXGIObject-derived interface starts its own methods at slot 7.

const (
	// IDXGIFactory1 : IUnknown(0-2) IDXGIObject(3-6) IDXGIFactory(7-11) IDXGIFactory1(12-13)
	slotFactoryEnumAdapters1 = 12

	// IDXGIAdapter1 : IUnknown(0-2) IDXGIObject(3-6) IDXGIAdapter(7-9) IDXGIAdapter1(10)
	slotAdapterEnumOutputs = 7
	slotAdapter1GetDesc1   = 10

	// IDXGIDevice : IUnknown(0-2) IDXGIObject(3-6) IDXGIDevice(7-11)
	slotDeviceGetAdapter = 7

	// IDXGIOutput  : IUnknown(0-2) IDXGIObject(3-6) IDXGIOutput(7-18)
	slotOutputGetDesc = 7
	// IDXGIOutput1 : IDXGIOutput(0-18) IDXGIOutput1(19-22)
	slotOutput1DuplicateOutput = 22

	// IDXGIOutputDuplication : IUnknown(0-2) IDXGIObject(3-6) own methods(7-14)
	slotDuplGetDesc              = 7
	slotDuplAcquireNextFrame     = 8
	slotDuplGetFrameDirtyRects   = 9
	slotDuplGetFramePointerShape = 11
	slotDuplReleaseFrame         = 14

	// ID3D11Device : IUnknown(0-2) own methods from 3. CreateBuffer(3), CreateTexture1D(4),
	// CreateTexture2D(5). Note this chain does NOT include IDXGIObject, so it starts at 3, not
	// 7 — mixing the two up is an easy way to call the wrong method with no diagnostic beyond a
	// crash or E_INVALIDARG.
	slotDeviceCreateTexture2D = 5

	// ID3D11DeviceContext : IUnknown(0-2) ID3D11DeviceChild(3-6) own methods from 7.
	// Map is the 8th own method and Unmap the 9th; CopyResource is the 41st.
	slotContextMap          = 14
	slotContextUnmap        = 15
	slotContextCopyResource = 47

	// ID3D11Texture2D : IUnknown(0-2) ID3D11DeviceChild(3-6) ID3D11Resource(7-9) GetDesc(10)
	slotTexture2DGetDesc = 10
)

// comCallVoid invokes a vtable slot whose method returns void.
//
// Separate from comCall because a void method leaves whatever happened to be in the return
// register, and interpreting that as an HRESULT produces confident nonsense — a "failure" from
// CopyResource, which cannot fail, sends debugging in entirely the wrong direction.
func comCallVoid(this unsafe.Pointer, slot int, args ...uintptr) {
	comCall(this, slot, args...)
}

// ─── DLL entry points ────────────────────────────────────────────────────────

var (
	modDXGI  = windows.NewLazySystemDLL("dxgi.dll")
	modD3D11 = windows.NewLazySystemDLL("d3d11.dll")

	procCreateDXGIFactory1 = modDXGI.NewProc("CreateDXGIFactory1")
	procD3D11CreateDevice  = modD3D11.NewProc("D3D11CreateDevice")
)

// D3D11 constants.
const (
	d3dDriverTypeUnknown  = 0
	d3dDriverTypeHardware = 1
	d3dDriverTypeWARP     = 5

	d3d11SDKVersion = 7

	d3dFeatureLevel11_0 = 0xb000
	d3dFeatureLevel10_1 = 0xa100
	d3dFeatureLevel10_0 = 0xa000
	d3dFeatureLevel9_1  = 0x9100
)

// dxgiOutputDesc mirrors DXGI_OUTPUT_DESC.
type dxgiOutputDesc struct {
	DeviceName         [32]uint16
	DesktopCoordinates struct{ Left, Top, Right, Bottom int32 }
	AttachedToDesktop  int32
	Rotation           uint32
	Monitor            windows.Handle
}

// dxgiAdapterDesc1 mirrors DXGI_ADAPTER_DESC1.
type dxgiAdapterDesc1 struct {
	Description           [128]uint16
	VendorID              uint32
	DeviceID              uint32
	SubSysID              uint32
	Revision              uint32
	DedicatedVideoMemory  uintptr
	DedicatedSystemMemory uintptr
	SharedSystemMemory    uintptr
	AdapterLUID           struct{ LowPart, HighPart uint32 }
	Flags                 uint32
}

// dxgiOutduplDesc mirrors DXGI_OUTDUPL_DESC.
type dxgiOutduplDesc struct {
	ModeDesc struct {
		Width, Height    uint32
		RefreshRate      struct{ Numerator, Denominator uint32 }
		Format           uint32
		ScanlineOrdering uint32
		Scaling          uint32
	}
	Rotation                   uint32
	DesktopImageInSystemMemory int32
}

// dxgiOutduplFrameInfo mirrors DXGI_OUTDUPL_FRAME_INFO.
type dxgiOutduplFrameInfo struct {
	LastPresentTime           int64
	LastMouseUpdateTime       int64
	AccumulatedFrames         uint32
	RectsCoalesced            int32
	ProtectedContentMaskedOut int32
	PointerPosition           struct {
		Position struct{ X, Y int32 }
		Visible  int32
	}
	TotalMetadataBufferSize uint32
	PointerShapeBufferSize  uint32
}

// dxgiOutduplPointerShapeInfo mirrors DXGI_OUTDUPL_POINTER_SHAPE_INFO.
//
// HotSpot is a POINT (two int32). No padding is needed: every field is 4 bytes and the struct
// is naturally 24 bytes, which is what GetFramePointerShape writes.
type dxgiOutduplPointerShapeInfo struct {
	Type     uint32
	Width    uint32
	Height   uint32
	Pitch    uint32
	HotSpotX int32
	HotSpotY int32
}

// ─── D3D11 texture readback ──────────────────────────────────────────────────

// iidID3D11Texture2D is needed to get from the IDXGIResource that AcquireNextFrame returns to
// something CopyResource will accept.
var iidID3D11Texture2D = windows.GUID{
	Data1: 0x6f15aaf2, Data2: 0xd208, Data3: 0x4e89,
	Data4: [8]byte{0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c},
}

const (
	// d3d11UsageStaging is the only usage a CPU may map for reading. The duplicated desktop
	// texture itself is GPU-resident and cannot be mapped, which is why every frame is copied
	// into a staging texture first.
	d3d11UsageStaging = 3

	d3d11CPUAccessRead = 0x20000

	d3d11MapRead = 1

	// dxgiFormatB8G8R8A8Unorm is what Desktop Duplication produces, and conveniently already
	// matches the BGRA byte order capture.Frame specifies.
	dxgiFormatB8G8R8A8Unorm = 87
)

// d3d11Texture2DDesc mirrors D3D11_TEXTURE2D_DESC. Eleven uint32 fields, no padding.
type d3d11Texture2DDesc struct {
	Width          uint32
	Height         uint32
	MipLevels      uint32
	ArraySize      uint32
	Format         uint32
	SampleDescCnt  uint32
	SampleDescQual uint32
	Usage          uint32
	BindFlags      uint32
	CPUAccessFlags uint32
	MiscFlags      uint32
}

// d3d11MappedSubresource mirrors D3D11_MAPPED_SUBRESOURCE.
//
// RowPitch is the field that matters most here: it is the staging texture's own stride, padded
// for alignment, and it is NOT width*4. Copying width*4*height bytes straight out of pData
// produces a progressively sheared image. This is why capture.Frame carries a Stride.
type d3d11MappedSubresource struct {
	PData      unsafe.Pointer
	RowPitch   uint32
	DepthPitch uint32
}

// rect mirrors RECT, used by GetFrameDirtyRects.
type rect struct {
	Left, Top, Right, Bottom int32
}
