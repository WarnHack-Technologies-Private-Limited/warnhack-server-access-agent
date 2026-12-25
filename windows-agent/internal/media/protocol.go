// Package media implements the agent's half of the RDP media protocol.
//
// AUTHORITATIVE DEFINITION: the media protocol. The other two
// implementations are the relay (the forwarder, which reads only the
// header) and the browser viewer's hooks/useRdpTransport.ts plus RdpViewer.tsx payload
// parsers. All three must agree byte for byte.
//
// A field-order disagreement here does NOT fail loudly. The relay forwards on the header
// alone and never inspects a payload, so a mismatch reaches the viewer as a plausible
// frame carrying wrong numbers — a desktop rendered at the wrong size, or a latency figure
// derived from a garbage timestamp. That is why every layout below is spelled out and
// tested against fixed bytes rather than round-tripped against itself: a round trip passes
// happily when both sides are wrong in the same way.
package media

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Frame types, band 0x20–0x2F. Must match the relay and the
// viewer in the web app.
const (
	TypeHello             byte = 0x20
	TypeHelloAck          byte = 0x21
	TypeVideo             byte = 0x22
	TypeInput             byte = 0x23
	TypeClipboard         byte = 0x24
	TypeQualitySet        byte = 0x25
	TypeQualityState      byte = 0x26
	TypeLatencyProbe      byte = 0x27
	TypeLatencyAck        byte = 0x28
	TypeError             byte = 0x29
	TypeRefresh           byte = 0x2A
	TypeResolutionRequest byte = 0x2B
	TypeSessionControl    byte = 0x2C
	TypeCapability        byte = 0x2D
	TypeCursor            byte = 0x2E // agent → viewer: pointer shape / visibility
	TypeDisplaySelect     byte = 0x2F // viewer → agent: pick which monitor to capture
)

// HeaderSize is 1 (type) + 4 (streamID) + 4 (payload length).
const HeaderSize = 9

// StreamControl is the single-display session's stream.
const StreamControl uint32 = 0

// MaxPayloadSize matches the relay's cap. Checked before allocating, so a corrupt length
// cannot be turned into an unbounded allocation on the agent.
const MaxPayloadSize = 4 << 20

// ProtocolVersion is the only version this agent speaks.
//
// uint16 because the wire field is two bytes. It was a byte until the HELLO layout was
// corrected against the media protocol and the relay's negotiate
// package; a single-byte version made the encoder write a payload the relay could not
// parse..
const ProtocolVersion uint16 = 1

var (
	ErrShortFrame     = errors.New("frame shorter than the 9-byte header")
	ErrPayloadTooLong = errors.New("payload exceeds the maximum frame size")
	ErrPayloadSize    = errors.New("declared payload length does not match the data")
	ErrTypeOutOfBand  = errors.New("frame type outside the media band 0x20-0x2F")
	ErrShortPayload   = errors.New("payload shorter than the frame type requires")
)

// Frame is a decoded media frame.
type Frame struct {
	Type     byte
	StreamID uint32
	Payload  []byte
}

// Encode serialises a frame. Big-endian throughout, matching the relay and the viewer's
// DataView calls, which pass `false` for littleEndian.
func Encode(t byte, streamID uint32, payload []byte) []byte {
	buf := make([]byte, HeaderSize+len(payload))
	buf[0] = t
	binary.BigEndian.PutUint32(buf[1:5], streamID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[HeaderSize:], payload)
	return buf
}

// Decode parses a frame, copying the payload.
//
// The copy is deliberate: the caller reads into a reused buffer, and a slice view would
// be mutated under whoever is still holding the frame.
func Decode(data []byte) (*Frame, error) {
	if len(data) < HeaderSize {
		return nil, ErrShortFrame
	}
	t := data[0]
	if t < 0x20 || t > 0x2F {
		return nil, fmt.Errorf("%w: got 0x%02x", ErrTypeOutOfBand, t)
	}
	length := binary.BigEndian.Uint32(data[5:9])
	if length > MaxPayloadSize {
		return nil, fmt.Errorf("%w: declared %d", ErrPayloadTooLong, length)
	}
	if len(data) < HeaderSize+int(length) {
		return nil, fmt.Errorf("%w: declared %d, have %d", ErrPayloadSize, length, len(data)-HeaderSize)
	}
	payload := make([]byte, length)
	copy(payload, data[HeaderSize:HeaderSize+int(length)])
	return &Frame{Type: t, StreamID: binary.BigEndian.Uint32(data[1:5]), Payload: payload}, nil
}

// TypeName returns a readable name, for logs.
//
// Mirrors gateway.TypeName. Logging "QUALITY_SET" rather than "0x25" is the difference
// between a log line that explains itself and one that needs the protocol document open
// beside it.
func TypeName(t byte) string {
	switch t {
	case TypeHello:
		return "HELLO"
	case TypeHelloAck:
		return "HELLO_ACK"
	case TypeVideo:
		return "VIDEO"
	case TypeInput:
		return "INPUT"
	case TypeClipboard:
		return "CLIPBOARD"
	case TypeQualitySet:
		return "QUALITY_SET"
	case TypeQualityState:
		return "QUALITY_STATE"
	case TypeLatencyProbe:
		return "LATENCY_PROBE"
	case TypeLatencyAck:
		return "LATENCY_ACK"
	case TypeError:
		return "ERROR"
	case TypeRefresh:
		return "REFRESH"
	case TypeResolutionRequest:
		return "RESOLUTION_REQUEST"
	case TypeSessionControl:
		return "SESSION_CONTROL"
	case TypeCapability:
		return "CAPABILITY"
	case TypeCursor:
		return "CURSOR"
	case TypeDisplaySelect:
		return "DISPLAY_SELECT"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", t)
	}
}

// ── HELLO / HELLO_ACK ───────────────────────────────────────

// SupportedVersions lists the protocol versions this agent speaks, highest first.
//
// Highest-first matches the relay's negotiate.Supported, which picks the first
// version it also supports. Ordering therefore expresses preference, not just
// membership.
func SupportedVersions() []uint16 {
	return []uint16{ProtocolVersion}
}

// EncodeHello lists the versions this agent supports.
//
// Layout:
//
//	[count: 1][version: 2 BE] × count
//
// This previously wrote a single version byte with no count. The relay's DecodeHello
// read that byte as the count, then found the payload three bytes short and failed the
// handshake — so the agent could never establish a data connection at all. The old
// test was a round trip through this package's own decoder, which agreed with the bug.
func EncodeHello(versions []uint16) []byte {
	payload := make([]byte, 1+2*len(versions))
	payload[0] = byte(len(versions))
	for i, v := range versions {
		binary.BigEndian.PutUint16(payload[1+2*i:], v)
	}
	return Encode(TypeHello, StreamControl, payload)
}

// DecodeHelloAck reads the version the relay selected.
//
// Two bytes, big-endian. Reading only the first byte returned 0 for the relay's
// selection of version 1, because the high byte is the one that is zero.
func DecodeHelloAck(payload []byte) (uint16, error) {
	if len(payload) < 2 {
		return 0, fmt.Errorf("%w: HELLO_ACK needs 2 bytes, got %d", ErrShortPayload, len(payload))
	}
	return binary.BigEndian.Uint16(payload[0:2]), nil
}

// DecodeHello parses a HELLO payload. Present so tests assert the exact bytes the relay
// will read, rather than only this package's own round trip.
func DecodeHello(payload []byte) ([]uint16, error) {
	if len(payload) < 1 {
		return nil, fmt.Errorf("%w: HELLO carries no count", ErrShortPayload)
	}
	count := int(payload[0])
	if count == 0 {
		return nil, fmt.Errorf("%w: HELLO carried no versions", ErrShortPayload)
	}
	if len(payload) < 1+2*count {
		return nil, fmt.Errorf("%w: HELLO count %d needs %d bytes, got %d",
			ErrShortPayload, count, 1+2*count, len(payload))
	}
	versions := make([]uint16, count)
	for i := range versions {
		versions[i] = binary.BigEndian.Uint16(payload[1+2*i:])
	}
	return versions, nil
}

// ── CAPABILITY (0x2D) ───────────────────────────────────────

// Capability is what the viewer needs to configure its decoder.
type Capability struct {
	HardwareEncoder bool
	Width, Height   uint16
	TargetFPS       uint8
	DisplayCount    uint8
	EncoderName     string
}

// EncodeCapability lays out: flags(1) width(2) height(2) fps(1) displays(1) nameLen(1) name.
//
// The name length is a single byte, so the encoder name is truncated to 255 bytes rather
// than overflowing it — a longer name would wrap the length and the viewer would read a
// short, garbled string with no error.
func EncodeCapability(c Capability) []byte {
	name := []byte(c.EncoderName)
	if len(name) > 255 {
		name = name[:255]
	}
	p := make([]byte, 8+len(name))
	if c.HardwareEncoder {
		p[0] = 0x01
	}
	binary.BigEndian.PutUint16(p[1:3], c.Width)
	binary.BigEndian.PutUint16(p[3:5], c.Height)
	p[5] = c.TargetFPS
	p[6] = c.DisplayCount
	p[7] = byte(len(name))
	copy(p[8:], name)
	return Encode(TypeCapability, StreamControl, p)
}

// DecodeCapability parses a CAPABILITY payload. Present so the tests verify the exact
// layout the viewer expects rather than only the agent's own round trip.
func DecodeCapability(p []byte) (Capability, error) {
	if len(p) < 8 {
		return Capability{}, fmt.Errorf("%w: CAPABILITY needs 8 bytes, got %d", ErrShortPayload, len(p))
	}
	nameLen := int(p[7])
	if len(p) < 8+nameLen {
		return Capability{}, fmt.Errorf("%w: CAPABILITY name declared %d, have %d",
			ErrShortPayload, nameLen, len(p)-8)
	}
	return Capability{
		HardwareEncoder: p[0]&0x01 != 0,
		Width:           binary.BigEndian.Uint16(p[1:3]),
		Height:          binary.BigEndian.Uint16(p[3:5]),
		TargetFPS:       p[5],
		DisplayCount:    p[6],
		EncoderName:     string(p[8 : 8+nameLen]),
	}, nil
}

// ── CLIPBOARD (0x24) ────────────────────────────────────────

// MaxClipboardBytes caps a clipboard transfer. A desktop clipboard can hold megabytes (a copied
// image, a huge selection); forwarding that as text helps no one and a hostile peer could use it
// to flood. Text past this is truncated on a UTF-8 boundary by the encoder.
const MaxClipboardBytes = 256 << 10

// EncodeClipboard carries UTF-8 clipboard text. The payload is the text itself, no header.
func EncodeClipboard(text string) []byte {
	b := []byte(text)
	if len(b) > MaxClipboardBytes {
		b = b[:safeUTF8Cut(b, MaxClipboardBytes)]
	}
	return Encode(TypeClipboard, StreamControl, b)
}

// DecodeClipboard reads clipboard text. Over-long payloads are truncated rather than rejected:
// partial clipboard text is more useful than none, and the relay already bounds total frame size.
func DecodeClipboard(p []byte) string {
	if len(p) > MaxClipboardBytes {
		p = p[:safeUTF8Cut(p, MaxClipboardBytes)]
	}
	return string(p)
}

// safeUTF8Cut returns a length <= limit that does not split a multi-byte UTF-8 rune.
func safeUTF8Cut(b []byte, limit int) int {
	if limit >= len(b) {
		return len(b)
	}
	// Back up off any continuation bytes (10xxxxxx) so the cut lands on a rune boundary.
	for limit > 0 && b[limit]&0xC0 == 0x80 {
		limit--
	}
	return limit
}

// ── CURSOR (0x2E) ───────────────────────────────────────────

// Cursor is a pointer update for the viewer, which renders its own cursor locally.
type Cursor struct {
	// VisibleValid marks Visible as meaningful. A shape-only update leaves it false.
	VisibleValid bool
	Visible      bool

	// HasShape marks the bitmap fields as present. Width/Height are pixels; HotX/HotY the
	// click point from the top-left; RGBA is straight (non-premultiplied) R,G,B,A with no row
	// padding, Width*Height*4 bytes.
	HasShape      bool
	Width, Height uint16
	HotX, HotY    uint16
	RGBA          []byte
}

// cursorFlag bits.
const (
	cursorFlagVisibleValid = 0x01
	cursorFlagVisible      = 0x02
	cursorFlagHasShape     = 0x04
)

// EncodeCursor lays out: flags(1) [ hotX(2) hotY(2) width(2) height(2) rgba ] when HasShape.
//
// No position travels: the viewer draws the cursor at the real local pointer position and only
// needs to know what it looks like and whether it shows. A visibility-only update is three
// bytes.
func EncodeCursor(c Cursor) []byte {
	var flags byte
	if c.VisibleValid {
		flags |= cursorFlagVisibleValid
	}
	if c.Visible {
		flags |= cursorFlagVisible
	}
	if c.HasShape {
		flags |= cursorFlagHasShape
		p := make([]byte, 9+len(c.RGBA))
		p[0] = flags
		binary.BigEndian.PutUint16(p[1:3], c.HotX)
		binary.BigEndian.PutUint16(p[3:5], c.HotY)
		binary.BigEndian.PutUint16(p[5:7], c.Width)
		binary.BigEndian.PutUint16(p[7:9], c.Height)
		copy(p[9:], c.RGBA)
		return Encode(TypeCursor, StreamControl, p)
	}
	return Encode(TypeCursor, StreamControl, []byte{flags})
}

// DecodeCursor parses a CURSOR payload, for tests and the harness viewer.
func DecodeCursor(p []byte) (Cursor, error) {
	if len(p) < 1 {
		return Cursor{}, fmt.Errorf("%w: CURSOR needs a flags byte", ErrShortPayload)
	}
	c := Cursor{
		VisibleValid: p[0]&cursorFlagVisibleValid != 0,
		Visible:      p[0]&cursorFlagVisible != 0,
	}
	if p[0]&cursorFlagHasShape == 0 {
		return c, nil
	}
	if len(p) < 9 {
		return Cursor{}, fmt.Errorf("%w: CURSOR shape needs 9 header bytes, got %d", ErrShortPayload, len(p))
	}
	c.HasShape = true
	c.HotX = binary.BigEndian.Uint16(p[1:3])
	c.HotY = binary.BigEndian.Uint16(p[3:5])
	c.Width = binary.BigEndian.Uint16(p[5:7])
	c.Height = binary.BigEndian.Uint16(p[7:9])
	need := int(c.Width) * int(c.Height) * 4
	if len(p)-9 < need {
		return Cursor{}, fmt.Errorf("%w: CURSOR bitmap declared %dx%d (%d bytes), have %d",
			ErrShortPayload, c.Width, c.Height, need, len(p)-9)
	}
	c.RGBA = p[9 : 9+need]
	return c, nil
}

// ── DISPLAY_SELECT (0x2F) ───────────────────────────────────

// DecodeDisplaySelect reads the monitor index a viewer asked to capture.
//
// Layout: [index: 1]. The agent clamps an out-of-range index rather than erroring, so a viewer
// that raced a monitor being unplugged still gets a working session.
func DecodeDisplaySelect(p []byte) (uint8, error) {
	if len(p) < 1 {
		return 0, fmt.Errorf("%w: DISPLAY_SELECT needs 1 byte", ErrShortPayload)
	}
	return p[0], nil
}

// ── VIDEO (0x22) ────────────────────────────────────────────

// Video is one encoded frame.
type Video struct {
	Keyframe      bool
	Width, Height uint16
	// CapturedAt is when the compositor produced the pixels, NOT when this frame was
	// encoded or sent. The viewer's glass-to-glass figure is measured from it, so
	// restamping it at send time would hide exactly the latency the budget is about.
	CapturedAt time.Time
	Bitstream  []byte
}

// EncodeVideo lays out: captureTsUnixMicros(8) flags(1) width(2) height(2) bitstream.
//
// TIMESTAMP FIRST. This is the order the media protocol specifies and the
// order the relay already implements. Putting flags first — which is the intuitive
// layout and what a first pass at this file did — produces frames the relay's own decoder
// reads as a capture timestamp of roughly 2262 AD and a garbage resolution, while the
// relay itself forwards them happily because it only reads the 9-byte header.
//
// Microseconds since the Unix epoch, unsigned big-endian. The viewer reassembles it from
// two 32-bit halves because JavaScript numbers cannot hold 64 bits exactly; microseconds
// stay exact until the year 285,000.
func EncodeVideo(v Video) []byte {
	p := make([]byte, 13+len(v.Bitstream))
	binary.BigEndian.PutUint64(p[0:8], uint64(v.CapturedAt.UnixMicro()))
	if v.Keyframe {
		p[8] = 0x01
	}
	binary.BigEndian.PutUint16(p[9:11], v.Width)
	binary.BigEndian.PutUint16(p[11:13], v.Height)
	copy(p[13:], v.Bitstream)
	return Encode(TypeVideo, StreamControl, p)
}

// DecodeVideo parses a VIDEO payload, for tests and for the harness viewer.
func DecodeVideo(p []byte) (Video, error) {
	if len(p) < 13 {
		return Video{}, fmt.Errorf("%w: VIDEO needs 13 bytes, got %d", ErrShortPayload, len(p))
	}
	return Video{
		CapturedAt: time.UnixMicro(int64(binary.BigEndian.Uint64(p[0:8]))),
		Keyframe:   p[8]&0x01 != 0,
		Width:      binary.BigEndian.Uint16(p[9:11]),
		Height:     binary.BigEndian.Uint16(p[11:13]),
		Bitstream:  p[13:],
	}, nil
}

// ── INPUT (0x23) ────────────────────────────────────────────

// Input event types. Must match useRdpInput.ts's RDP_INPUT_* values.
const (
	InputKey     byte = 0x01
	InputPointer byte = 0x02
	InputMotion  byte = 0x03
	InputScroll  byte = 0x04
	// InputSAS asks the agent to generate the secure attention sequence (Ctrl+Alt+Del). It
	// carries no body: injected input cannot produce the SAS, so the agent calls SendSAS
	// instead, and there is nothing for the viewer to describe but the request itself.
	InputSAS byte = 0x05
)

// Pointer buttons. Must match useRdpInput.ts's RDP_BUTTON_* values.
const (
	ButtonLeft   byte = 1
	ButtonMiddle byte = 2
	ButtonRight  byte = 3
)

// Input is one decoded input event.
type Input struct {
	Type byte
	Down bool
	// SentAt is the viewer's event timestamp, carried by every event type.
	SentAt time.Time
	// VirtualKey is a Windows virtual key code, for InputKey.
	VirtualKey uint16
	// X, Y are desktop pixel coordinates, for InputPointer and InputMotion.
	X, Y uint16
	// Button is the pointer button, for InputPointer.
	Button byte
	// DX, DY are scroll deltas in wheel notches, for InputScroll. Signed.
	DX, DY int16
}

// inputHeaderSize is eventType(1) + eventTsUnixMicros(8).
const inputHeaderSize = 9

// DecodeInput parses an INPUT payload.
//
// Layouts, which is authoritative:
//
//	common  : [eventType: 1][eventTsUnixMicros: 8 BE]
//	0x01 key    : [virtualKey: 2 BE][down: 1]
//	0x02 pointer: [x: 2 BE][y: 2 BE][buttons: 1][down: 1]
//	0x03 motion : [x: 2 BE][y: 2 BE]
//	0x04 scroll : [dx: 2 BE signed][dy: 2 BE signed]
//
// Note that `down` comes AFTER the coordinates and the button, not before. A layout that
// puts it first still decodes to plausible values — a keypress for some other key, a click
// at some other point — so nothing errors and the desktop simply misbehaves.
func DecodeInput(p []byte) (Input, error) {
	if len(p) < inputHeaderSize {
		return Input{}, fmt.Errorf("%w: INPUT needs %d header bytes, got %d",
			ErrShortPayload, inputHeaderSize, len(p))
	}

	in := Input{
		Type:   p[0],
		SentAt: time.UnixMicro(int64(binary.BigEndian.Uint64(p[1:9]))),
	}
	body := p[inputHeaderSize:]

	switch p[0] {
	case InputKey:
		if len(body) < 3 {
			return Input{}, fmt.Errorf("%w: key event needs 3 body bytes, got %d", ErrShortPayload, len(body))
		}
		in.VirtualKey = binary.BigEndian.Uint16(body[0:2])
		in.Down = body[2] != 0

	case InputPointer:
		if len(body) < 6 {
			return Input{}, fmt.Errorf("%w: pointer event needs 6 body bytes, got %d", ErrShortPayload, len(body))
		}
		in.X = binary.BigEndian.Uint16(body[0:2])
		in.Y = binary.BigEndian.Uint16(body[2:4])
		in.Button = body[4]
		in.Down = body[5] != 0

	case InputMotion:
		if len(body) < 4 {
			return Input{}, fmt.Errorf("%w: motion event needs 4 body bytes, got %d", ErrShortPayload, len(body))
		}
		in.X = binary.BigEndian.Uint16(body[0:2])
		in.Y = binary.BigEndian.Uint16(body[2:4])

	case InputScroll:
		if len(body) < 4 {
			return Input{}, fmt.Errorf("%w: scroll event needs 4 body bytes, got %d", ErrShortPayload, len(body))
		}
		in.DX = int16(binary.BigEndian.Uint16(body[0:2]))
		in.DY = int16(binary.BigEndian.Uint16(body[2:4]))

	case InputSAS:
		// No body. The event is the whole message.

	default:
		return Input{}, fmt.Errorf("unknown input event type 0x%02x", p[0])
	}

	return in, nil
}

// ── LATENCY_PROBE / LATENCY_ACK ─────────────────────────────

// LatencyProbe is the viewer's clock-offset probe.
type LatencyProbe struct {
	// Nonce is 8 bytes, not 4. The doc specifies [nonce: 8].
	Nonce        uint64
	ViewerSentMs uint64
}

// DecodeLatencyProbe parses nonce(8) viewerSendTs(8).
func DecodeLatencyProbe(p []byte) (LatencyProbe, error) {
	if len(p) < 16 {
		return LatencyProbe{}, fmt.Errorf("%w: LATENCY_PROBE needs 16 bytes, got %d", ErrShortPayload, len(p))
	}
	return LatencyProbe{
		Nonce:        binary.BigEndian.Uint64(p[0:8]),
		ViewerSentMs: binary.BigEndian.Uint64(p[8:16]),
	}, nil
}

// EncodeLatencyAck lays out nonce(8) viewerSendTs(8) agentRecvTs(8) agentSendTs(8).
//
// FOUR values, not three. The doc carries agentRecvTs AND agentSendTs so the viewer can
// separate network round-trip time from host processing delay — the point being that a
// user must be able to tell a slow host from a slow network. Omitting agentSendTs collapses
// those two into one number and the distinction is gone.
//
// The viewer's own send time is echoed back UNCHANGED. The viewer derives the offset from
// the difference between its own clock and this echo, so "correcting" it here would
// corrupt the very measurement it feeds.
func EncodeLatencyAck(nonce, viewerSentMs uint64, agentRecv, agentSend time.Time) []byte {
	p := make([]byte, 32)
	binary.BigEndian.PutUint64(p[0:8], nonce)
	binary.BigEndian.PutUint64(p[8:16], viewerSentMs)
	binary.BigEndian.PutUint64(p[16:24], uint64(agentRecv.UnixMilli()))
	binary.BigEndian.PutUint64(p[24:32], uint64(agentSend.UnixMilli()))
	return Encode(TypeLatencyAck, StreamControl, p)
}

// ── ERROR / SESSION_CONTROL ─────────────────────────────────

// ERROR categories, the same values as in the relay and the viewer.
//
// Numeric, one byte. These were previously sent as a UTF-8 category name, which the
// viewer would have read as a category byte of 'c' (0x63) followed by garbage detail.
const (
	ErrCategoryUnknownFrameType     byte = 0x01 // detail carries the offending value
	ErrCategoryProtocolViolation    byte = 0x02
	ErrCategoryDecodeFailure        byte = 0x03
	ErrCategoryCaptureFailure       byte = 0x04
	ErrCategoryEncodeFailure        byte = 0x05
	ErrCategoryInputInjectionFailed byte = 0x06
	ErrCategoryClipboardWriteFailed byte = 0x07
	ErrCategoryLogonFailure         byte = 0x08
)

// EncodeError sends a category and operator detail.
//
// Layout: [category: 1][detail: remaining bytes, UTF-8].
//
// The payload reaches a browser, so detail carries no token material, no credential, no
// clipboard content and no video content — it is for logs and operator display.
func EncodeError(category byte, detail string) []byte {
	p := make([]byte, 1+len(detail))
	p[0] = category
	copy(p[1:], detail)
	return Encode(TypeError, StreamControl, p)
}

// DecodeError parses an ERROR payload. ERROR is bidirectional, so the agent can receive
// one from the viewer.
func DecodeError(p []byte) (category byte, detail string, err error) {
	if len(p) < 1 {
		return 0, "", fmt.Errorf("%w: ERROR carries no category", ErrShortPayload)
	}
	return p[0], string(p[1:]), nil
}

// DecodeSessionControl parses a SESSION_CONTROL payload: relay → party.
//
// Layout: [reason: 1][detail: remaining bytes, UTF-8]. This is how the relay closes a
// session, including when the control plane revokes authorization mid-stream, so an
// agent that cannot read it would keep capturing and encoding for a session that has
// already ended.
func DecodeSessionControl(p []byte) (reason byte, detail string, err error) {
	if len(p) < 1 {
		return 0, "", fmt.Errorf("%w: SESSION_CONTROL carries no reason", ErrShortPayload)
	}
	return p[0], string(p[1:]), nil
}

// DecodeResolutionRequest parses width(2) height(2).
func DecodeResolutionRequest(p []byte) (width, height uint16, err error) {
	if len(p) < 4 {
		return 0, 0, fmt.Errorf("%w: RESOLUTION_REQUEST needs 4 bytes, got %d", ErrShortPayload, len(p))
	}
	return binary.BigEndian.Uint16(p[0:2]), binary.BigEndian.Uint16(p[2:4]), nil
}
