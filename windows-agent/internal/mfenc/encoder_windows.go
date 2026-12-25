//go:build windows

package mfenc

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Encoder drives the in-box Media Foundation H.264 encoder MFT with real pixels.
//
// Probe established that the MFT instantiates and accepts the media types. This actually pushes
// frames through it, which is the part that can still fail: type negotiation succeeding says
// nothing about whether ProcessInput/ProcessOutput produce a valid bitstream.
//
// THREADING: Media Foundation is initialised per-thread, and an MFT driven from a goroutine that
// migrates between OS threads will fail in ways that look random. The caller MUST hold
// runtime.LockOSThread() for the whole lifetime of an Encoder, from NewEncoder to Close.
type Encoder struct {
	transform unsafe.Pointer

	cfg Config

	// providesSamples records MFT_OUTPUT_STREAM_PROVIDES_SAMPLES. When set, the MFT allocates
	// output samples and passing one is an error; when clear, we must allocate. Guessing wrong
	// yields E_INVALIDARG from a call whose arguments look fine.
	providesSamples bool
	outputSize      uint32

	frameIndex int64
	closed     bool
}

// Packet and the Encoder error values are declared in mfenc.go so they exist on any platform.

// Media Foundation HRESULTs that are control flow rather than errors.
const (
	mfETransformNeedMoreInput = 0xC00D6D72
	mfETransformStreamChange  = 0xC00D6D61
	mfENotAccepting           = 0xC00D36B5
)

// MFT_MESSAGE_TYPE values.
const (
	mftMessageCommandFlush         = 0x0
	mftMessageCommandDrain         = 0x1
	mftMessageNotifyBeginStreaming = 0x10000000
	mftMessageNotifyEndStreaming   = 0x10000001
	mftMessageNotifyEndOfStream    = 0x10000002
	mftMessageNotifyStartOfStream  = 0x10000003
)

// MFT_OUTPUT_STREAM_PROVIDES_SAMPLES
const mftOutputStreamProvidesSamples = 0x100

// Additional vtable slots for the encode path.
//
// IMFTransform : IUnknown(0-2) then own methods from 3, in declaration order. ProcessMessage is
// the 21st own method, ProcessInput the 22nd, ProcessOutput the 23rd.
const (
	slotTransformGetOutputStreamInfo = 7
	slotTransformGetAttributes       = 8
	slotTransformProcessMessage      = 23
	slotTransformProcessInput        = 24
	slotTransformProcessOutput       = 25
)

// IMFSample : IUnknown(0-2) IMFAttributes(3-32) then own methods from 33.
//
// IMFAttributes contributes 30 methods, which is why these numbers look large. Deriving them by
// hand is error-prone, so the chain is spelled out: GetItem, GetItemType, CompareItem, Compare,
// GetUINT32, GetUINT64, GetDouble, GetGUID, GetStringLength, GetString, GetAllocatedString,
// GetBlobSize, GetBlob, GetAllocatedBlob, GetUnknown, SetItem, DeleteItem, DeleteAllItems,
// SetUINT32, SetUINT64, SetDouble, SetGUID, SetString, SetBlob, SetUnknown, LockStore,
// UnlockStore, GetCount, GetItemByIndex, CopyAllItems.
const (
	slotAttrGetUINT32 = 7

	slotSampleSetSampleTime             = 36
	slotSampleSetSampleDuration         = 38
	slotSampleConvertToContiguousBuffer = 41
	slotSampleAddBuffer                 = 42
)

// IMFMediaBuffer : IUnknown(0-2) then own methods from 3.
const (
	slotBufferLock             = 3
	slotBufferUnlock           = 4
	slotBufferSetCurrentLength = 6
)

var (
	procMFCreateSample       = modMfplat.NewProc("MFCreateSample")
	procMFCreateMemoryBuffer = modMfplat.NewProc("MFCreateMemoryBuffer")
)

var (
	// MF_LOW_LATENCY. Set on the transform's attributes, this is what tells the encoder not to
	// buffer frames for lookahead. Without it the MFT may hold several frames before emitting
	// anything, which is latency the budget cannot absorb.
	mfLowLatency = windows.GUID{Data1: 0x9c27891a, Data2: 0xed7a, Data3: 0x40e1, Data4: [8]byte{0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}}

	// MF_MT_MPEG2_PROFILE, set to Baseline. Baseline has no B-frames by definition, which is a
	// stronger guarantee than asking an encoder to disable them and hoping it obliged.
	mfMTMPEG2Profile = windows.GUID{Data1: 0xad76a80b, Data2: 0x2d5c, Data3: 0x4e0b, Data4: [8]byte{0xb3, 0x75, 0x64, 0xe5, 0x20, 0x13, 0x70, 0x36}}

	// MF_MT_MAX_KEYFRAME_SPACING, in frames.
	mfMTMaxKeyframeSpacing = windows.GUID{Data1: 0xc16eb52b, Data2: 0x73a1, Data3: 0x476f, Data4: [8]byte{0x8d, 0x62, 0x83, 0x9d, 0x6a, 0x02, 0x06, 0x52}}

	// MFSampleExtension_CleanPoint marks a keyframe on an output sample. The relay needs this to
	// serve a joining viewer without waiting for the next natural IDR.
	mfSampleExtensionCleanPoint = windows.GUID{Data1: 0x9cdf01d8, Data2: 0xa0f0, Data3: 0x43ba, Data4: [8]byte{0xb0, 0x77, 0xea, 0xa0, 0x6c, 0xbd, 0x72, 0x8a}}
)

// eAVEncH264VProfile_Base
const avEncH264ProfileBase = 66

// mftOutputDataBuffer mirrors MFT_OUTPUT_DATA_BUFFER.
//
// The explicit padding fields matter: on amd64 the pointer members are 8-byte aligned, so the
// DWORDs are each followed by 4 bytes of padding. Omitting them makes Go pack the struct to 24
// bytes where Windows expects 32, and ProcessOutput then reads pSample from the wrong offset.
type mftOutputDataBuffer struct {
	StreamID uint32
	_        uint32
	Sample   unsafe.Pointer
	Status   uint32
	_        uint32
	Events   unsafe.Pointer
}

// mftOutputStreamInfo mirrors MFT_OUTPUT_STREAM_INFO.
type mftOutputStreamInfo struct {
	Flags     uint32
	Size      uint32
	Alignment uint32
}

// NewEncoder starts Media Foundation and configures the H.264 encoder MFT.
//
// The caller must already hold runtime.LockOSThread(); see the type comment.
func NewEncoder(cfg Config) (*Encoder, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	// S_FALSE means COM was already initialised on this thread, which is fine.
	if ret, _, _ := procCoInitializeEx.Call(0, uintptr(coinitApartmentThreaded)); ret != 0 && ret != 1 {
		return nil, fmt.Errorf("CoInitializeEx: %s", hrString(uint32(ret)))
	}
	if ret, _, _ := procMFStartup.Call(uintptr(mfVersion), uintptr(mfStartupNoSocket)); ret != 0 {
		return nil, fmt.Errorf("MFStartup: %s", hrString(uint32(ret)))
	}

	e := &Encoder{cfg: cfg}
	ok := false
	defer func() {
		if !ok {
			e.Close()
		}
	}()

	var transform unsafe.Pointer
	if ret, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidH264Encoder)),
		0,
		uintptr(clsctxInprocServer),
		uintptr(unsafe.Pointer(&iidIMFTransform)),
		uintptr(unsafe.Pointer(&transform)),
	); ret != 0 {
		return nil, fmt.Errorf("CoCreateInstance(CLSID_MSH264EncoderMFT): %s", hrString(uint32(ret)))
	}
	e.transform = transform

	// Low latency must be requested before the types are set, while the MFT is still
	// configurable. A failure here is not fatal — the encoder still works, just with more
	// buffering — so it is deliberately not treated as an error.
	var attrs unsafe.Pointer
	if hr := comCall(transform, slotTransformGetAttributes, uintptr(unsafe.Pointer(&attrs))); hr == 0 && attrs != nil {
		comCall(attrs, slotAttrSetUINT32, uintptr(unsafe.Pointer(&mfLowLatency)), 1)
		release(attrs)
	}

	// Output type BEFORE input type. Reversed, the MFT returns MF_E_TRANSFORM_TYPE_NOT_SET from
	// SetInputType, which reads like a missing attribute on the input type rather than an
	// ordering problem.
	outType, hr := e.createOutputType()
	if hr != 0 {
		return nil, fmt.Errorf("build H.264 output type: %s", hrString(hr))
	}
	if hr := comCall(transform, slotTransformSetOutputType, 0, uintptr(outType), 0); hr != 0 {
		release(outType)
		return nil, fmt.Errorf("SetOutputType H.264 %dx%d @%dfps %dbps: %s",
			cfg.Width, cfg.Height, cfg.FrameRate, cfg.BitrateBps, hrString(hr))
	}
	release(outType)

	inType, hr := createMediaType(&mfVideoFormatNV12, cfg, false)
	if hr != 0 {
		return nil, fmt.Errorf("build NV12 input type: %s", hrString(hr))
	}
	if hr := comCall(transform, slotTransformSetInputType, 0, uintptr(inType), 0); hr != 0 {
		release(inType)
		return nil, fmt.Errorf("SetInputType NV12 %dx%d: %s", cfg.Width, cfg.Height, hrString(hr))
	}
	release(inType)

	var info mftOutputStreamInfo
	if hr := comCall(transform, slotTransformGetOutputStreamInfo, 0, uintptr(unsafe.Pointer(&info))); hr != 0 {
		return nil, fmt.Errorf("GetOutputStreamInfo: %s", hrString(hr))
	}
	e.providesSamples = info.Flags&mftOutputStreamProvidesSamples != 0
	e.outputSize = info.Size
	if e.outputSize == 0 {
		// Some encoders report 0 and expect the caller to choose. A compressed frame cannot
		// exceed the raw frame, so that is a safe ceiling.
		e.outputSize = cfg.Width * cfg.Height * 4
	}

	// Streaming notifications. Without these some MFTs accept input and silently produce
	// nothing, which is indistinguishable from an encoder that needs more frames.
	if hr := comCall(transform, slotTransformProcessMessage, uintptr(mftMessageNotifyBeginStreaming), 0); hr != 0 {
		return nil, fmt.Errorf("NOTIFY_BEGIN_STREAMING: %s", hrString(hr))
	}
	if hr := comCall(transform, slotTransformProcessMessage, uintptr(mftMessageNotifyStartOfStream), 0); hr != 0 {
		return nil, fmt.Errorf("NOTIFY_START_OF_STREAM: %s", hrString(hr))
	}

	ok = true
	return e, nil
}

// createOutputType builds the H.264 output media type, with Baseline profile and a keyframe
// spacing derived from the config.
func (e *Encoder) createOutputType() (unsafe.Pointer, uint32) {
	mt, hr := createMediaType(&mfVideoFormatH264, e.cfg, true)
	if hr != 0 {
		return nil, hr
	}
	// Baseline profile guarantees no B-frames, so no frame depends on a later-captured frame.
	comCall(mt, slotAttrSetUINT32, uintptr(unsafe.Pointer(&mfMTMPEG2Profile)), avEncH264ProfileBase)

	if gop := e.cfg.KeyframeSpacing; gop > 0 {
		comCall(mt, slotAttrSetUINT32, uintptr(unsafe.Pointer(&mfMTMaxKeyframeSpacing)), uintptr(gop))
	}
	return mt, 0
}

// ProvidesSamples reports whether the MFT allocates its own output samples.
func (e *Encoder) ProvidesSamples() bool { return e.providesSamples }

// OutputBufferSize reports the output buffer size the MFT asked for.
func (e *Encoder) OutputBufferSize() uint32 { return e.outputSize }

// Encode submits one NV12 frame and returns whatever packets the encoder produced.
//
// An empty result is normal and not an error: the encoder pipelines, so the first frames produce
// nothing. pts is the frame's presentation time.
func (e *Encoder) Encode(nv12 []byte, pts time.Duration) ([]Packet, error) {
	if e.closed {
		return nil, errors.New("encoder is closed")
	}
	want := int(e.cfg.Width) * int(e.cfg.Height) * 3 / 2
	if len(nv12) < want {
		return nil, fmt.Errorf("NV12 buffer is %d bytes, need %d for %dx%d",
			len(nv12), want, e.cfg.Width, e.cfg.Height)
	}

	sample, err := e.makeInputSample(nv12[:want], pts)
	if err != nil {
		return nil, err
	}

	hr := comCall(e.transform, slotTransformProcessInput, 0, uintptr(sample), 0)
	// The MFT holds its own reference for as long as it needs the sample, so releasing here is
	// correct and required — not releasing leaks a buffer per frame.
	release(sample)

	if hr == mfENotAccepting {
		// Output must be drained before more input is accepted. Drain, then the caller resubmits.
		packets, derr := e.drainAvailable()
		if derr != nil {
			return packets, derr
		}
		return packets, nil
	}
	if hr != 0 {
		return nil, fmt.Errorf("ProcessInput: %s", hrString(hr))
	}

	return e.drainAvailable()
}

// makeInputSample wraps an NV12 buffer in an IMFSample.
//
// A fresh sample and buffer per frame. Reusing them would avoid two allocations, but the MFT may
// still hold a reference to the previous sample when the next is submitted, and overwriting a
// buffer the encoder is reading corrupts output in a way that looks like an encoder bug. Left as
// a measured optimisation rather than an assumed one.
func (e *Encoder) makeInputSample(nv12 []byte, pts time.Duration) (unsafe.Pointer, error) {
	var buf unsafe.Pointer
	if ret, _, _ := procMFCreateMemoryBuffer.Call(uintptr(len(nv12)), uintptr(unsafe.Pointer(&buf))); ret != 0 {
		return nil, fmt.Errorf("MFCreateMemoryBuffer(%d): %s", len(nv12), hrString(uint32(ret)))
	}

	var dst *byte
	var maxLen, curLen uint32
	if hr := comCall(buf, slotBufferLock,
		uintptr(unsafe.Pointer(&dst)),
		uintptr(unsafe.Pointer(&maxLen)),
		uintptr(unsafe.Pointer(&curLen)),
	); hr != 0 {
		release(buf)
		return nil, fmt.Errorf("IMFMediaBuffer::Lock: %s", hrString(hr))
	}
	copy(unsafe.Slice(dst, len(nv12)), nv12)
	comCall(buf, slotBufferUnlock)

	// SetCurrentLength is not optional. A buffer with a current length of 0 is an empty buffer
	// as far as the MFT is concerned, and the encoder emits nothing while reporting success.
	if hr := comCall(buf, slotBufferSetCurrentLength, uintptr(len(nv12))); hr != 0 {
		release(buf)
		return nil, fmt.Errorf("SetCurrentLength(%d): %s", len(nv12), hrString(hr))
	}

	var sample unsafe.Pointer
	if ret, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&sample))); ret != 0 {
		release(buf)
		return nil, fmt.Errorf("MFCreateSample: %s", hrString(uint32(ret)))
	}
	if hr := comCall(sample, slotSampleAddBuffer, uintptr(buf)); hr != 0 {
		release(buf)
		release(sample)
		return nil, fmt.Errorf("IMFSample::AddBuffer: %s", hrString(hr))
	}
	release(buf) // the sample owns it now

	// Media Foundation times are in 100-nanosecond units.
	hns := int64(pts / 100)
	comCall(sample, slotSampleSetSampleTime, uintptr(hns))
	comCall(sample, slotSampleSetSampleDuration, uintptr(e.frameDurationHNS()))
	e.frameIndex++

	return sample, nil
}

func (e *Encoder) frameDurationHNS() int64 {
	if e.cfg.FrameRate == 0 {
		return 0
	}
	return int64(10_000_000 / e.cfg.FrameRate)
}

// drainAvailable pulls every packet the encoder currently has.
func (e *Encoder) drainAvailable() ([]Packet, error) {
	var out []Packet
	for {
		p, more, err := e.processOutput()
		if err != nil {
			return out, err
		}
		if !more {
			return out, nil
		}
		if p != nil {
			out = append(out, *p)
		}
	}
}

// processOutput attempts one ProcessOutput. more is false when the encoder has nothing further
// for now.
func (e *Encoder) processOutput() (p *Packet, more bool, err error) {
	var sample unsafe.Pointer
	if !e.providesSamples {
		// The MFT expects a caller-allocated sample.
		if sample, err = e.makeOutputSample(); err != nil {
			return nil, false, err
		}
		defer release(sample)
	}

	db := mftOutputDataBuffer{Sample: sample}
	var status uint32

	hr := comCall(e.transform, slotTransformProcessOutput,
		0, // flags
		1, // one output buffer
		uintptr(unsafe.Pointer(&db)),
		uintptr(unsafe.Pointer(&status)),
	)

	switch hr {
	case 0:
		// nothing
	case mfETransformNeedMoreInput:
		return nil, false, nil
	case mfETransformStreamChange:
		// The MFT wants its output type renegotiated. Surfaced rather than handled here: it
		// happens on a resolution change, which this design answers with a new encoder.
		return nil, false, ErrStreamChange
	default:
		return nil, false, fmt.Errorf("ProcessOutput: %s", hrString(hr))
	}

	// When the MFT allocates, db.Sample is its sample and must be released by us.
	produced := db.Sample
	if e.providesSamples && produced != nil {
		defer release(produced)
	}
	if produced == nil {
		return nil, true, nil
	}

	data, err := sampleBytes(produced)
	if err != nil {
		return nil, true, err
	}

	pkt := Packet{Data: data, Keyframe: sampleIsKeyframe(produced)}
	return &pkt, true, nil
}

// makeOutputSample allocates a sample large enough for one encoded frame.
func (e *Encoder) makeOutputSample() (unsafe.Pointer, error) {
	var buf unsafe.Pointer
	if ret, _, _ := procMFCreateMemoryBuffer.Call(uintptr(e.outputSize), uintptr(unsafe.Pointer(&buf))); ret != 0 {
		return nil, fmt.Errorf("MFCreateMemoryBuffer(%d) for output: %s", e.outputSize, hrString(uint32(ret)))
	}
	var sample unsafe.Pointer
	if ret, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&sample))); ret != 0 {
		release(buf)
		return nil, fmt.Errorf("MFCreateSample for output: %s", hrString(uint32(ret)))
	}
	if hr := comCall(sample, slotSampleAddBuffer, uintptr(buf)); hr != 0 {
		release(buf)
		release(sample)
		return nil, fmt.Errorf("AddBuffer on output sample: %s", hrString(hr))
	}
	release(buf)
	return sample, nil
}

// sampleBytes copies an output sample's bytes out.
//
// ConvertToContiguousBuffer first, because a sample may carry several buffers and reading only
// the first would silently truncate the frame.
func sampleBytes(sample unsafe.Pointer) ([]byte, error) {
	var buf unsafe.Pointer
	if hr := comCall(sample, slotSampleConvertToContiguousBuffer, uintptr(unsafe.Pointer(&buf))); hr != 0 {
		return nil, fmt.Errorf("ConvertToContiguousBuffer: %s", hrString(hr))
	}
	defer release(buf)

	var src *byte
	var maxLen, curLen uint32
	if hr := comCall(buf, slotBufferLock,
		uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&maxLen)),
		uintptr(unsafe.Pointer(&curLen)),
	); hr != 0 {
		return nil, fmt.Errorf("Lock output buffer: %s", hrString(hr))
	}
	// Copy rather than alias: the buffer is released as soon as this returns.
	out := make([]byte, curLen)
	if curLen > 0 {
		copy(out, unsafe.Slice(src, curLen))
	}
	comCall(buf, slotBufferUnlock)
	return out, nil
}

// sampleIsKeyframe reads MFSampleExtension_CleanPoint.
func sampleIsKeyframe(sample unsafe.Pointer) bool {
	var v uint32
	hr := comCall(sample, slotAttrGetUINT32,
		uintptr(unsafe.Pointer(&mfSampleExtensionCleanPoint)),
		uintptr(unsafe.Pointer(&v)),
	)
	return hr == 0 && v != 0
}

// Drain flushes the encoder and returns any remaining packets. Call at end of stream.
func (e *Encoder) Drain() ([]Packet, error) {
	if e.closed {
		return nil, errors.New("encoder is closed")
	}
	if hr := comCall(e.transform, slotTransformProcessMessage, uintptr(mftMessageNotifyEndOfStream), 0); hr != 0 {
		return nil, fmt.Errorf("NOTIFY_END_OF_STREAM: %s", hrString(hr))
	}
	if hr := comCall(e.transform, slotTransformProcessMessage, uintptr(mftMessageCommandDrain), 0); hr != 0 {
		return nil, fmt.Errorf("COMMAND_DRAIN: %s", hrString(hr))
	}
	return e.drainAvailable()
}

// Close releases the MFT and shuts Media Foundation down. Idempotent.
func (e *Encoder) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true

	if e.transform != nil {
		comCall(e.transform, slotTransformProcessMessage, uintptr(mftMessageCommandFlush), 0)
		comCall(e.transform, slotTransformProcessMessage, uintptr(mftMessageNotifyEndStreaming), 0)
		release(e.transform)
		e.transform = nil
	}
	procMFShutdown.Call()
	procCoUninitialize.Call()
	return nil
}
