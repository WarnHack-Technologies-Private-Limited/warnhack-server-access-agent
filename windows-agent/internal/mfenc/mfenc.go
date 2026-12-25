// Package mfenc drives the Media Foundation H.264 encoder.
//
// Media Foundation is chosen over a bundled encoder (openh264, x264) for one concrete
// reason: it is COM, so it can be driven from Go through syscall with no cgo. A bundled
// encoder means cgo, which means the Linux CI runner can no longer cross-compile the agent
// and `scripts/build.sh` would need a Windows build agent. That was flagged as a
// complication for every build; keeping this cgo-free avoids it.
//
// This file holds the platform-independent types. The COM calls are in mfenc_windows.go.
package mfenc

import (
	"errors"
	"fmt"
)

// Config describes the encode the agent wants.
//
// The defaults come from the requirements rather than from what the encoder prefers:
// 1920x1080 at 30 fps is the measurement configuration, and the low-latency
// constraints of live video (no B-frames, no look-ahead, no frame depending on a later
// captured frame) are expressed as encoder settings rather than hoped for.
type Config struct {
	Width      uint32
	Height     uint32
	FrameRate  uint32
	BitrateBps uint32

	// KeyframeSpacing is the maximum gap between keyframes, in frames, set as
	// MF_MT_MAX_KEYFRAME_SPACING. Zero leaves the encoder's own default.
	//
	// Keyframes are expensive and a joining viewer cannot start without one, so this trades
	// bandwidth against join and recovery time.
	KeyframeSpacing uint32
}

// DefaultConfig returns the measurement configuration.
func DefaultConfig() Config {
	return Config{
		Width:           1920,
		Height:          1080,
		FrameRate:       30,
		BitrateBps:      6_000_000, // a reasonable 1080p30 desktop bitrate; the `balanced` preset tunes this
		KeyframeSpacing: 60,        // two seconds at 30fps
	}
}

// Validate rejects a configuration the encoder cannot accept.
func (c Config) Validate() error {
	if c.Width == 0 || c.Height == 0 {
		return fmt.Errorf("width and height must be non-zero, got %dx%d", c.Width, c.Height)
	}
	// H.264 requires even dimensions for 4:2:0 chroma. An odd value is accepted by some
	// encoders and silently produces a corrupt stream, so reject it here.
	if c.Width%2 != 0 || c.Height%2 != 0 {
		return fmt.Errorf("width and height must be even for 4:2:0 chroma, got %dx%d", c.Width, c.Height)
	}
	// The capture frame rate is 1 to 60.
	if c.FrameRate < 1 || c.FrameRate > 60 {
		return fmt.Errorf("frame rate must be between 1 and 60, got %d", c.FrameRate)
	}
	if c.BitrateBps == 0 {
		return fmt.Errorf("bitrate must be non-zero")
	}
	return nil
}

// ProbeResult reports what the Media Foundation encoder can do on this host.
//
// The distinction that matters is between "the MFT is registered" and "the MFT works".
// Registration only says a COM class exists; it does not say the encoder instantiates or
// accepts the format we need. Each field below is a separate stage so a failure names which.
type ProbeResult struct {
	// PlatformStarted reports whether MFStartup succeeded.
	PlatformStarted bool
	// EncoderCreated reports whether the H.264 encoder MFT instantiated.
	EncoderCreated bool
	// OutputTypeSet reports whether the encoder accepted H.264 output at the requested
	// resolution, frame rate, and bitrate.
	OutputTypeSet bool
	// InputTypeSet reports whether the encoder accepted NV12 input at the same geometry.
	// Media Foundation requires the output type to be set first, so this failing while
	// OutputTypeSet succeeded usually means a geometry or format mismatch.
	InputTypeSet bool
	// InputStreamCount and OutputStreamCount come from IMFTransform::GetStreamCount and
	// should both be 1 for this encoder.
	InputStreamCount  uint32
	OutputStreamCount uint32
	// Stage names where the probe stopped, and Err carries the HRESULT detail.
	Stage string
	Err   string
}

// CgoFree reports whether a usable encoder was found without needing a bundled codec.
//
// This is the release-pipeline answer: true means the Linux runner keeps cross-compiling
// the agent, false means CI needs a Windows build agent and a C toolchain.
func (p ProbeResult) CgoFree() bool {
	return p.PlatformStarted && p.EncoderCreated && p.OutputTypeSet && p.InputTypeSet
}

// Packet is one encoded access unit, plus whether it is a keyframe.
//
// Declared here rather than in the Windows file so callers typecheck on the Linux CI runner.
type Packet struct {
	Data     []byte
	Keyframe bool
}

// Errors from Encoder.
var (
	// ErrNeedMoreInput is MF_E_TRANSFORM_NEED_MORE_INPUT. Normal, not a failure: the encoder
	// pipelines, so the first frames submitted produce no output at all.
	ErrNeedMoreInput = errors.New("encoder needs more input before it will produce output")

	// ErrStreamChange is MF_E_TRANSFORM_STREAM_CHANGE — the MFT wants its output type
	// renegotiated. Raised on a resolution change, which this design answers by building a new
	// encoder rather than renegotiating in place.
	ErrStreamChange = errors.New("the encoder's output type must be renegotiated")
)
