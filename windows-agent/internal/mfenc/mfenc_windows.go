//go:build windows

package mfenc

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Interface handles are unsafe.Pointer, converted to uintptr only inside a syscall argument
// list. That is the only conversion direction the unsafe package documents as safe, and
// carrying them as uintptr trips `go vet` for a real reason.

var (
	modMfplat = windows.NewLazySystemDLL("mfplat.dll")
	modOle32  = windows.NewLazySystemDLL("ole32.dll")

	procMFStartup         = modMfplat.NewProc("MFStartup")
	procMFShutdown        = modMfplat.NewProc("MFShutdown")
	procMFCreateMediaType = modMfplat.NewProc("MFCreateMediaType")

	procCoInitializeEx   = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize   = modOle32.NewProc("CoUninitialize")
	procCoCreateInstance = modOle32.NewProc("CoCreateInstance")
)

// MF_VERSION for Windows 7 and later. MFStartup rejects an older value.
const mfVersion = 0x00020070

// MFSTARTUP_NOSOCKET: the agent has no use for the MF socket layer.
const mfStartupNoSocket = 1

// COINIT_APARTMENTTHREADED. Media Foundation MFTs are happiest in an STA when driven from a
// single goroutine, which is how the encoder will be used — one goroutine owns the encoder.
const coinitApartmentThreaded = 0x2

// CLSCTX_INPROC_SERVER
const clsctxInprocServer = 0x1

var (
	// CLSID_MSH264EncoderMFT — the in-box Media Foundation H.264 encoder.
	clsidH264Encoder = windows.GUID{Data1: 0x6ca50344, Data2: 0x051a, Data3: 0x4ded, Data4: [8]byte{0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35}}
	// IID_IMFTransform
	iidIMFTransform = windows.GUID{Data1: 0xbf94c121, Data2: 0x5b05, Data3: 0x4e6f, Data4: [8]byte{0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d}}

	// Media type major/sub GUIDs. The Data1 of a video subtype is its FOURCC.
	mfMediaTypeVideo  = windows.GUID{Data1: 0x73646976, Data2: 0x0000, Data3: 0x0010, Data4: [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}
	mfVideoFormatH264 = windows.GUID{Data1: 0x34363248, Data2: 0x0000, Data3: 0x0010, Data4: [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}} // 'H264'
	mfVideoFormatNV12 = windows.GUID{Data1: 0x3231564e, Data2: 0x0000, Data3: 0x0010, Data4: [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}} // 'NV12'

	// Media type attribute keys.
	mfMTMajorType     = windows.GUID{Data1: 0x48eba18e, Data2: 0xf8c9, Data3: 0x4687, Data4: [8]byte{0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f}}
	mfMTSubtype       = windows.GUID{Data1: 0xf7e34c9a, Data2: 0x42e8, Data3: 0x4714, Data4: [8]byte{0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5}}
	mfMTFrameSize     = windows.GUID{Data1: 0x1652c33d, Data2: 0xd6b2, Data3: 0x4012, Data4: [8]byte{0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d}}
	mfMTFrameRate     = windows.GUID{Data1: 0xc459a2e8, Data2: 0x3d2c, Data3: 0x4e44, Data4: [8]byte{0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0}}
	mfMTAvgBitrate    = windows.GUID{Data1: 0x20332624, Data2: 0xfb0d, Data3: 0x4d9e, Data4: [8]byte{0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e}}
	mfMTInterlaceMode = windows.GUID{Data1: 0xe2724bb8, Data2: 0xe676, Data3: 0x4806, Data4: [8]byte{0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd}}
)

// MFVideoInterlace_Progressive. Desktop capture is progressive; leaving this unset makes
// some encoders reject the type outright.
const mfVideoInterlaceProgressive = 2

// IMFAttributes / IMFMediaType vtable slots.
//
// IMFAttributes : IUnknown(0-2) then its own methods from 3. SetUINT32 is the 19th of those
// (3+18=21), SetUINT64 the 20th (22), SetGUID the 22nd (24).
const (
	slotAttrSetUINT32 = 21
	slotAttrSetUINT64 = 22
	slotAttrSetGUID   = 24
)

// IMFTransform vtable slots: IUnknown(0-2) then its own methods from 3.
const (
	slotTransformGetStreamCount = 4
	slotTransformSetInputType   = 15
	slotTransformSetOutputType  = 16
)

// comCall invokes vtable slot `slot` on the interface at `this`.
func comCall(this unsafe.Pointer, slot int, args ...uintptr) uint32 {
	if this == nil {
		return 0x80070057 // E_INVALIDARG
	}
	vtbl := *(**[64]uintptr)(this)
	all := make([]uintptr, 0, len(args)+1)
	all = append(all, uintptr(this))
	all = append(all, args...)
	ret, _, _ := syscall.SyscallN(vtbl[slot], all...)
	return uint32(ret)
}

func release(this unsafe.Pointer) {
	if this != nil {
		comCall(this, 2) // IUnknown::Release
	}
}

func hrString(hr uint32) string {
	switch hr {
	case 0:
		return "S_OK"
	case 0x80070057:
		return "E_INVALIDARG (0x80070057)"
	case 0x80004002:
		return "E_NOINTERFACE (0x80004002)"
	case 0x80040154:
		return "REGDB_E_CLASSNOTREG (0x80040154) - the MFT is not registered on this host"
	case 0xC00D36B4:
		return "MF_E_INVALIDMEDIATYPE (0xC00D36B4) - the encoder rejected this format"
	case 0xC00D36E6:
		return "MF_E_ATTRIBUTENOTFOUND (0xC00D36E6)"
	case 0xC00D36B3:
		return "MF_E_INVALIDSTREAMNUMBER (0xC00D36B3)"
	case 0xC00D36BA:
		return "MF_E_TRANSFORM_TYPE_NOT_SET (0xC00D36BA) - set the output type before the input type"
	default:
		return fmt.Sprintf("HRESULT 0x%08X", hr)
	}
}

// Probe determines whether a usable, cgo-free H.264 encoder exists on this host.
//
// It goes stage by stage — start the platform, create the MFT, set the output type, set the
// input type — and records where it stopped. Each stage failing means something different,
// and a single boolean would hide which.
func Probe(cfg Config) ProbeResult {
	var res ProbeResult

	if err := cfg.Validate(); err != nil {
		res.Stage = "config"
		res.Err = err.Error()
		return res
	}

	// An STA matches how the encoder will be driven: one goroutine owns it. A failure here
	// is not fatal if COM was already initialised on this thread with a compatible model.
	procCoInitializeEx.Call(0, coinitApartmentThreaded)
	defer procCoUninitialize.Call()

	if ret, _, _ := procMFStartup.Call(mfVersion, mfStartupNoSocket); uint32(ret) != 0 {
		res.Stage = "MFStartup"
		res.Err = hrString(uint32(ret))
		return res
	}
	defer procMFShutdown.Call()
	res.PlatformStarted = true

	var transform unsafe.Pointer
	ret, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidH264Encoder)),
		0, // no aggregate
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIMFTransform)),
		uintptr(unsafe.Pointer(&transform)),
	)
	if uint32(ret) != 0 {
		res.Stage = "CoCreateInstance(CLSID_MSH264EncoderMFT)"
		res.Err = hrString(uint32(ret))
		return res
	}
	defer release(transform)
	res.EncoderCreated = true

	// Stream counts should be 1 and 1. Anything else means this is not the MFT we expect.
	comCall(transform, slotTransformGetStreamCount,
		uintptr(unsafe.Pointer(&res.InputStreamCount)),
		uintptr(unsafe.Pointer(&res.OutputStreamCount)),
	)

	// Media Foundation requires the OUTPUT type first. Setting the input type first returns
	// MF_E_TRANSFORM_TYPE_NOT_SET, which reads like a missing attribute rather than an
	// ordering mistake.
	outType, hr := createMediaType(&mfVideoFormatH264, cfg, true)
	if hr != 0 {
		res.Stage = "create output media type"
		res.Err = hrString(hr)
		return res
	}
	defer release(outType)

	if hr := comCall(transform, slotTransformSetOutputType, 0, uintptr(outType), 0); hr != 0 {
		res.Stage = "SetOutputType(H264)"
		res.Err = hrString(hr)
		return res
	}
	res.OutputTypeSet = true

	// NV12 is the format DXGI Desktop Duplication output converts into most cheaply, and
	// the format the in-box encoder expects.
	inType, hr := createMediaType(&mfVideoFormatNV12, cfg, false)
	if hr != 0 {
		res.Stage = "create input media type"
		res.Err = hrString(hr)
		return res
	}
	defer release(inType)

	if hr := comCall(transform, slotTransformSetInputType, 0, uintptr(inType), 0); hr != 0 {
		res.Stage = "SetInputType(NV12)"
		res.Err = hrString(hr)
		return res
	}
	res.InputTypeSet = true
	res.Stage = "complete"
	return res
}

// createMediaType builds an IMFMediaType for the given subtype and geometry.
//
// withBitrate is set only for the output (compressed) type; an average bitrate on an
// uncompressed input type is meaningless and some encoders reject it.
func createMediaType(subtype *windows.GUID, cfg Config, withBitrate bool) (unsafe.Pointer, uint32) {
	var mt unsafe.Pointer
	if ret, _, _ := procMFCreateMediaType.Call(uintptr(unsafe.Pointer(&mt))); uint32(ret) != 0 {
		return nil, uint32(ret)
	}

	set := func(hr uint32) uint32 { return hr }

	if hr := set(comCall(mt, slotAttrSetGUID,
		uintptr(unsafe.Pointer(&mfMTMajorType)), uintptr(unsafe.Pointer(&mfMediaTypeVideo)))); hr != 0 {
		release(mt)
		return nil, hr
	}
	if hr := set(comCall(mt, slotAttrSetGUID,
		uintptr(unsafe.Pointer(&mfMTSubtype)), uintptr(unsafe.Pointer(subtype)))); hr != 0 {
		release(mt)
		return nil, hr
	}

	// MF_MT_FRAME_SIZE packs width in the high 32 bits and height in the low 32.
	frameSize := (uint64(cfg.Width) << 32) | uint64(cfg.Height)
	if hr := set(comCall(mt, slotAttrSetUINT64,
		uintptr(unsafe.Pointer(&mfMTFrameSize)), uintptr(frameSize))); hr != 0 {
		release(mt)
		return nil, hr
	}

	// MF_MT_FRAME_RATE packs numerator high, denominator low.
	frameRate := (uint64(cfg.FrameRate) << 32) | 1
	if hr := set(comCall(mt, slotAttrSetUINT64,
		uintptr(unsafe.Pointer(&mfMTFrameRate)), uintptr(frameRate))); hr != 0 {
		release(mt)
		return nil, hr
	}

	if hr := set(comCall(mt, slotAttrSetUINT32,
		uintptr(unsafe.Pointer(&mfMTInterlaceMode)), mfVideoInterlaceProgressive)); hr != 0 {
		release(mt)
		return nil, hr
	}

	if withBitrate {
		if hr := set(comCall(mt, slotAttrSetUINT32,
			uintptr(unsafe.Pointer(&mfMTAvgBitrate)), uintptr(cfg.BitrateBps))); hr != 0 {
			release(mt)
			return nil, hr
		}
	}
	return mt, 0
}
