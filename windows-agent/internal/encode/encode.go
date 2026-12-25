// Package encode defines the H.264 encoder interface the capture stacks feed.
//
// One interface covers hardware and software encoders so
// that the choice between them does not ripple upward. The interface is deliberately narrow: the
// agent hands over frames and reads back Annex B packets.
//
// Latency, not compression, is what this configuration optimises for. See Config.
package encode

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
)

// Packet is one encoded access unit in Annex B format, start codes included.
//
// Annex B rather than AVCC because the browser side feeds these to WebCodecs' VideoDecoder,
// and carrying start codes avoids rewriting every packet in the viewer.
type Packet struct {
	Data []byte

	// Keyframe marks an IDR. The relay needs this to answer a late joiner without waiting for
	// the next natural keyframe, and to satisfy the REFRESH frame (0x2A).
	Keyframe bool

	// CapturedAt is carried through from the source frame, not the time of encoding.
	//
	// This is the whole point of threading it through: glass-to-glass latency is measured from
	// when the compositor produced the pixels. Restamping it here would hide exactly the delay
	// the budget is about.
	CapturedAt time.Time

	// EncodedAt is when the encoder emitted this packet, so encode time is
	// EncodedAt.Sub(CapturedAt) minus capture and conversion.
	EncodedAt time.Time

	// Sequence is the source frame's sequence number, so a dropped frame is visible as a gap
	// rather than inferred from timing.
	Sequence uint64

	release func()
}

// Release returns the packet's buffer to the encoder. Callers MUST call it once the bytes have
// been handed to the transport. Same reasoning as capture.Frame.Release: at 6 Mbps this is a
// steady allocation stream that would otherwise be paid for in GC time.
func (p *Packet) Release() {
	if p.release != nil {
		r := p.release
		p.release = nil
		r()
	}
}

// NewPacket builds a Packet with a release hook, for implementations of Encoder.
func NewPacket(data []byte, keyframe bool, capturedAt, encodedAt time.Time, seq uint64, release func()) Packet {
	return Packet{
		Data:       data,
		Keyframe:   keyframe,
		CapturedAt: capturedAt,
		EncodedAt:  encodedAt,
		Sequence:   seq,
		release:    release,
	}
}

// Config configures an encoder for interactive use.
//
// There is deliberately no B-frame or look-ahead setting. Both improve compression by making a
// frame depend on a frame captured later, which means holding pixels back until that later frame
// arrives — one or more frame intervals of latency added before the network is even involved.
// For a remote desktop that is the wrong trade at any bitrate, so the option is absent rather
// than defaulted off, and an implementation that cannot disable them must fail Validate rather
// than quietly reorder.
type Config struct {
	// Width and Height must be even: H.264 4:2:0 chroma is subsampled by two in each direction,
	// so an odd dimension has no representation.
	Width, Height int

	FPS int

	// Bitrate in bits per second, average.
	Bitrate int

	// KeyframeInterval is the maximum gap between IDR frames.
	//
	// Keyframes are expensive and a new viewer cannot start without one, so this trades
	// bandwidth against join and recovery time. The relay also requests one on demand via
	// ForceKeyframe, which is the mechanism that actually serves late joiners; this interval is
	// the backstop for a viewer that lost sync without noticing.
	KeyframeInterval time.Duration
}

// Encoder configuration bounds.
const (
	MinFPS = 1
	MaxFPS = 60

	// MinBitrate is below anything usable at desktop resolutions; catching it here beats
	// debugging a smeared image.
	MinBitrate = 100_000
	MaxBitrate = 100_000_000

	DefaultBitrate          = 6_000_000
	DefaultKeyframeInterval = 2 * time.Second

	// MaxDimension is generous but bounded: an implausible value here usually means the
	// resolution came from a source that lies, such as GetSystemMetrics in session 0.
	MaxDimension = 8192
)

// Validate rejects configurations the encoder cannot honour, and fills in defaults.
func (c *Config) Validate() error {
	if c.Width <= 0 || c.Height <= 0 {
		return fmt.Errorf("dimensions must be positive, got %dx%d", c.Width, c.Height)
	}
	if c.Width > MaxDimension || c.Height > MaxDimension {
		return fmt.Errorf("dimensions %dx%d exceed the %d limit; check the source of this resolution",
			c.Width, c.Height, MaxDimension)
	}
	// Odd dimensions have no 4:2:0 representation. Some encoders accept them and pad silently,
	// which shows up as a green or duplicated edge column rather than an error.
	if c.Width%2 != 0 || c.Height%2 != 0 {
		return fmt.Errorf("dimensions must be even for 4:2:0 chroma, got %dx%d", c.Width, c.Height)
	}
	if c.FPS == 0 {
		c.FPS = 30
	}
	if c.FPS < MinFPS || c.FPS > MaxFPS {
		return fmt.Errorf("fps %d is outside the supported range %d-%d", c.FPS, MinFPS, MaxFPS)
	}
	if c.Bitrate == 0 {
		c.Bitrate = DefaultBitrate
	}
	if c.Bitrate < MinBitrate || c.Bitrate > MaxBitrate {
		return fmt.Errorf("bitrate %d is outside the supported range %d-%d", c.Bitrate, MinBitrate, MaxBitrate)
	}
	if c.KeyframeInterval == 0 {
		c.KeyframeInterval = DefaultKeyframeInterval
	}
	if c.KeyframeInterval < 0 {
		return fmt.Errorf("keyframe interval must not be negative, got %s", c.KeyframeInterval)
	}
	return nil
}

// GOPLength is the keyframe interval expressed in frames, which is what encoder APIs take.
//
// Rounded up and floored at 1, so a keyframe interval shorter than one frame means every frame
// is a keyframe rather than zero of them — a GOP of 0 means "infinite" to some encoders, which
// is the opposite of what a short interval asked for.
func (c Config) GOPLength() int {
	if c.FPS <= 0 || c.KeyframeInterval <= 0 {
		return 1
	}
	frames := int((c.KeyframeInterval*time.Duration(c.FPS) + time.Second - 1) / time.Second)
	if frames < 1 {
		return 1
	}
	return frames
}

// Info describes an encoder, for comparisons and for support.
type Info struct {
	// Name identifies the encoder, e.g. "mediafoundation-h264". Stable, used in metrics.
	Name string

	// Hardware reports whether encoding runs on a fixed-function or GPU encoder rather than the
	// CPU. Determines whether the CPU budget is under real pressure.
	Hardware bool

	// Cgo reports whether this implementation needs cgo. Recorded because a cgo encoder cannot
	// be cross-compiled by the Linux CI runner and would force a Windows build agent into
	// `.github/workflows/deploy-production.yml`.
	Cgo bool

	// Codec identifies the bitstream, e.g. "h264". One value today; present so a future codec
	// is a value rather than a new interface.
	Codec string
}

func (i Info) String() string {
	return fmt.Sprintf("%s: codec=%s hardware=%t cgo=%t", i.Name, i.Codec, i.Hardware, i.Cgo)
}

// Encoder turns captured frames into an H.264 elementary stream.
//
// Lifecycle: Start, then Submit frames and read Packets concurrently, then Close. Submit and
// Packets must be usable from different goroutines: an encoder with latency to hide pipelines
// internally, so requiring one packet per submitted frame in lockstep would serialise it.
type Encoder interface {
	// Start prepares the encoder. Must be called before Submit.
	Start(ctx context.Context, cfg Config) error

	// Submit hands a frame to the encoder. It does not block waiting for output.
	//
	// The encoder copies or converts what it needs and does not retain the frame, so the caller
	// may Release it as soon as Submit returns.
	//
	// Returns ErrWouldBlock if the encoder's input queue is full, which the caller answers by
	// dropping the frame — never by waiting. Falling behind must cost a dropped frame, not a
	// growing backlog, or latency climbs without bound while the picture stays smooth, which is
	// the worse failure for interactive use.
	Submit(frame capture.Frame) error

	// Packets delivers encoded output. Closed when encoding ends, after which Err explains why.
	Packets() <-chan Packet

	// ForceKeyframe requests an IDR at the next opportunity. Used to serve a joining viewer and
	// to answer the REFRESH frame (0x2A) without waiting for the natural keyframe interval.
	ForceKeyframe() error

	// Reconfigure changes bitrate and frame rate on a running encoder, for the QUALITY_SET
	// frame (0x25).
	//
	// Dimensions may not change: that requires a new stream and a new keyframe, so the caller
	// builds a fresh encoder instead. Implementations must reject a dimension change rather
	// than restarting silently, because a viewer decoding the old dimensions would render
	// garbage with no error.
	Reconfigure(cfg Config) error

	// Err returns why encoding ended, or nil if it ended cleanly.
	Err() error

	// Close releases resources. Idempotent.
	Close() error

	// Describe reports what this encoder is. Valid before Start.
	Describe() Info
}

// Errors from an Encoder.
var (
	// ErrWouldBlock means the input queue is full and the caller should drop the frame.
	ErrWouldBlock = errors.New("encoder input queue is full; drop this frame")

	// ErrUnsupported means this encoder cannot run on this host — no such MFT registered, or no
	// capable hardware. A candidate returning this is left out
	// rather than recorded as a failure.
	ErrUnsupported = errors.New("this encoder is not available on this host")

	// ErrDimensionChange means Reconfigure was asked to change frame size. Build a new encoder.
	ErrDimensionChange = errors.New("an encoder's dimensions cannot be changed; create a new encoder")

	// ErrNotStarted means Submit was called before Start.
	ErrNotStarted = errors.New("encoder has not been started")

	// ErrClosed means the encoder has been closed.
	ErrClosed = errors.New("encoder is closed")

	// ErrReorderingUnavailable means the implementation cannot be configured without frame
	// reordering. Such an implementation must fail rather than add a frame interval of latency
	// silently; see Config.
	ErrReorderingUnavailable = errors.New("encoder cannot disable frame reordering, which interactive use requires")
)
