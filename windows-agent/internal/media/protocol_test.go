package media

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// These assert against FIXED BYTES, not round trips.
//
// A round trip passes happily when the encoder and decoder are wrong in the same way, and
// that is the likely failure here: the other two implementations of this protocol are in
// Go (the relay) and TypeScript (the viewer), and the relay never inspects a payload at
// all. A field-order mismatch therefore reaches the viewer as a plausible frame carrying
// wrong numbers — a desktop at the wrong size, or a latency figure from a garbage
// timestamp — with nothing failing anywhere.

func TestHeaderLayoutIsBigEndian(t *testing.T) {
	got := Encode(TypeVideo, 0x01020304, []byte{0xAA, 0xBB})

	want := []byte{
		0x22,                   // type
		0x01, 0x02, 0x03, 0x04, // streamID, big-endian
		0x00, 0x00, 0x00, 0x02, // payload length, big-endian
		0xAA, 0xBB,
	}
	if !bytes.Equal(got, want) {
		t.Errorf("header = % x, want % x", got, want)
	}
}

func TestHeaderSizeIsNine(t *testing.T) {
	// Must equal the relay's protocol.HeaderSize and the viewer's RDP_HEADER_SIZE.
	if HeaderSize != 9 {
		t.Errorf("HeaderSize = %d, want 9", HeaderSize)
	}
}

func TestFrameTypeValuesMatchTheSharedEnum(t *testing.T) {
	// Must match the relay and the viewer in the web app.
	expected := map[string]byte{
		"HELLO": 0x20, "HELLO_ACK": 0x21, "VIDEO": 0x22, "INPUT": 0x23,
		"CLIPBOARD": 0x24, "QUALITY_SET": 0x25, "QUALITY_STATE": 0x26,
		"LATENCY_PROBE": 0x27, "LATENCY_ACK": 0x28, "ERROR": 0x29,
		"REFRESH": 0x2A, "RESOLUTION_REQUEST": 0x2B, "SESSION_CONTROL": 0x2C,
		"CAPABILITY": 0x2D,
	}
	actual := map[string]byte{
		"HELLO": TypeHello, "HELLO_ACK": TypeHelloAck, "VIDEO": TypeVideo, "INPUT": TypeInput,
		"CLIPBOARD": TypeClipboard, "QUALITY_SET": TypeQualitySet, "QUALITY_STATE": TypeQualityState,
		"LATENCY_PROBE": TypeLatencyProbe, "LATENCY_ACK": TypeLatencyAck, "ERROR": TypeError,
		"REFRESH": TypeRefresh, "RESOLUTION_REQUEST": TypeResolutionRequest,
		"SESSION_CONTROL": TypeSessionControl, "CAPABILITY": TypeCapability,
	}
	for name, want := range expected {
		if actual[name] != want {
			t.Errorf("%s = 0x%02x, want 0x%02x", name, actual[name], want)
		}
	}
}

func TestDecodeRejectsMalformedFrames(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"too short for a header", []byte{0x22, 0x00}, ErrShortFrame},
		{"type below the band", []byte{0x1F, 0, 0, 0, 0, 0, 0, 0, 0}, ErrTypeOutOfBand},
		{"type above the band", []byte{0x30, 0, 0, 0, 0, 0, 0, 0, 0}, ErrTypeOutOfBand},
		{"declared longer than supplied", []byte{0x22, 0, 0, 0, 0, 0, 0, 0, 10, 1, 2}, ErrPayloadSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Decode(tc.data); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// A declared length must be checked BEFORE allocating, or a corrupt header becomes an
// out-of-memory on the user's PC.
func TestDecodeRejectsAnOversizedDeclaredLength(t *testing.T) {
	data := make([]byte, HeaderSize)
	data[0] = TypeVideo
	// Declare 4 GiB.
	data[5], data[6], data[7], data[8] = 0xFF, 0xFF, 0xFF, 0xFF

	if _, err := Decode(data); !errors.Is(err, ErrPayloadTooLong) {
		t.Errorf("err = %v, want ErrPayloadTooLong", err)
	}
}

// The payload must be copied, not aliased: the caller reads into a reused buffer, and a
// view would be mutated under whoever still holds the frame.
func TestDecodeCopiesThePayload(t *testing.T) {
	buf := Encode(TypeVideo, 0, []byte{1, 2, 3})

	frame, err := Decode(buf)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	// Simulate the read buffer being reused.
	for i := range buf {
		buf[i] = 0xFF
	}
	if !bytes.Equal(frame.Payload, []byte{1, 2, 3}) {
		t.Errorf("payload = % x after the source buffer was overwritten; it was aliased", frame.Payload)
	}
}

// Fixed bytes, not a round trip.
//
// The previous version of this test was Decode(EncodeHello()) and asserted a single
// version byte. It passed while the encoder wrote a payload the relay could not
// parse, because the encoder and this package's decoder shared the same wrong
// assumption. A test must not take its expected value from the code it tests.
func TestHelloByteLayout(t *testing.T) {
	got := EncodeHello([]uint16{1})
	want := []byte{
		0x20,                   // HELLO
		0x00, 0x00, 0x00, 0x00, // stream 0
		0x00, 0x00, 0x00, 0x03, // payload length 3
		0x01,       // count
		0x00, 0x01, // version 1, big-endian
	}
	if !bytes.Equal(got, want) {
		t.Errorf("EncodeHello([1]) =\n % x\nwant\n % x", got, want)
	}
}

// The relay reads payload[0] as a count and then that many 2-byte versions. A HELLO of
// exactly one byte makes it read count=1 and come up three bytes short, failing the
// handshake with handshake-unreadable — the agent never connects.
func TestHelloIsLongerThanASingleByte(t *testing.T) {
	frame, err := Decode(EncodeHello(SupportedVersions()))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(frame.Payload) < 3 {
		t.Fatalf("HELLO payload is %d bytes; the relay needs at least 1 + 2×count", len(frame.Payload))
	}
	count := int(frame.Payload[0])
	if count == 0 {
		t.Fatal("HELLO declares a version count of zero, which the relay rejects")
	}
	if len(frame.Payload) < 1+2*count {
		t.Errorf("HELLO declares count %d but carries only %d payload bytes",
			count, len(frame.Payload))
	}
}

func TestEncodeHelloMultipleVersions(t *testing.T) {
	got := EncodeHello([]uint16{2, 1})
	frame, err := Decode(got)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := []byte{0x02, 0x00, 0x02, 0x00, 0x01}
	if !bytes.Equal(frame.Payload, want) {
		t.Errorf("payload = % x, want % x", frame.Payload, want)
	}

	versions, err := DecodeHello(frame.Payload)
	if err != nil {
		t.Fatalf("DecodeHello: %v", err)
	}
	if len(versions) != 2 || versions[0] != 2 || versions[1] != 1 {
		t.Errorf("versions = %v, want [2 1]", versions)
	}
}

// Highest first, matching the relay's negotiate.Supported, so ordering expresses
// preference.
func TestSupportedVersionsIsHighestFirst(t *testing.T) {
	v := SupportedVersions()
	if len(v) == 0 {
		t.Fatal("SupportedVersions is empty")
	}
	for i := 1; i < len(v); i++ {
		if v[i-1] < v[i] {
			t.Errorf("SupportedVersions is not highest-first: %v", v)
		}
	}
	if v[0] != ProtocolVersion {
		t.Errorf("SupportedVersions[0] = %d, want ProtocolVersion %d", v[0], ProtocolVersion)
	}
}

// The relay writes [selectedVersion: 2 BE]. Reading only the first byte returns 0 for a
// selection of version 1, because the zero is the high byte.
func TestDecodeHelloAckReadsTwoBigEndianBytes(t *testing.T) {
	v, err := DecodeHelloAck([]byte{0x00, 0x01})
	if err != nil {
		t.Fatalf("DecodeHelloAck: %v", err)
	}
	if v != 1 {
		t.Errorf("version = %d, want 1 — a one-byte read would give 0 here", v)
	}

	if v, err := DecodeHelloAck([]byte{0x01, 0x02}); err != nil || v != 0x0102 {
		t.Errorf("version = %d (err %v), want 0x0102 — confirms big-endian", v, err)
	}

	// One byte is short, not "version 1".
	if _, err := DecodeHelloAck([]byte{0x01}); !errors.Is(err, ErrShortPayload) {
		t.Error("a one-byte HELLO_ACK was accepted")
	}
	if _, err := DecodeHelloAck(nil); !errors.Is(err, ErrShortPayload) {
		t.Error("an empty HELLO_ACK was accepted")
	}
}

// ERROR is [category: 1][detail UTF-8] with a numeric category. Sending the category as
// a name made the viewer read 'c' (0x63) as the category and the rest as detail.
func TestErrorByteLayout(t *testing.T) {
	got := EncodeError(ErrCategoryUnknownFrameType, "0x2f")
	want := []byte{
		0x29,                   // ERROR
		0x00, 0x00, 0x00, 0x00, // stream 0
		0x00, 0x00, 0x00, 0x05, // payload length 5
		0x01, // category unknown-frame-type
		'0', 'x', '2', 'f',
	}
	if !bytes.Equal(got, want) {
		t.Errorf("EncodeError =\n % x\nwant\n % x", got, want)
	}
}

func TestErrorCategoryValues(t *testing.T) {
	for name, pair := range map[string]struct{ got, want byte }{
		"unknown-frame-type":      {ErrCategoryUnknownFrameType, 0x01},
		"protocol-violation":      {ErrCategoryProtocolViolation, 0x02},
		"decode-failure":          {ErrCategoryDecodeFailure, 0x03},
		"capture-failure":         {ErrCategoryCaptureFailure, 0x04},
		"encode-failure":          {ErrCategoryEncodeFailure, 0x05},
		"input-injection-failure": {ErrCategoryInputInjectionFailed, 0x06},
		"clipboard-write-failure": {ErrCategoryClipboardWriteFailed, 0x07},
		"logon-failure":           {ErrCategoryLogonFailure, 0x08},
	} {
		if pair.got != pair.want {
			t.Errorf("category %s = 0x%02x, want 0x%02x", name, pair.got, pair.want)
		}
	}
}

func TestDecodeError(t *testing.T) {
	cat, detail, err := DecodeError([]byte{0x04, 'o', 'k'})
	if err != nil {
		t.Fatalf("DecodeError: %v", err)
	}
	if cat != ErrCategoryCaptureFailure || detail != "ok" {
		t.Errorf("category 0x%02x detail %q", cat, detail)
	}
	if _, _, err := DecodeError(nil); !errors.Is(err, ErrShortPayload) {
		t.Error("an empty ERROR was accepted")
	}
}

// An ERROR with no detail is legitimate: most categories need none.
func TestErrorWithNoDetail(t *testing.T) {
	frame, err := Decode(EncodeError(ErrCategoryEncodeFailure, ""))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(frame.Payload) != 1 || frame.Payload[0] != ErrCategoryEncodeFailure {
		t.Errorf("payload = % x, want a single category byte", frame.Payload)
	}
}

// SESSION_CONTROL is how the relay ends a session, including on a control-plane
// revocation. An agent that cannot read it keeps capturing for a session that is over.
func TestDecodeSessionControl(t *testing.T) {
	reason, detail, err := DecodeSessionControl([]byte{0x03, 'e', 'x', 'p'})
	if err != nil {
		t.Fatalf("DecodeSessionControl: %v", err)
	}
	if reason != 0x03 || detail != "exp" {
		t.Errorf("reason 0x%02x detail %q", reason, detail)
	}
	if _, _, err := DecodeSessionControl(nil); !errors.Is(err, ErrShortPayload) {
		t.Error("an empty SESSION_CONTROL was accepted")
	}
}

// Exact byte layout, because the viewer's parseCapability reads these offsets directly.
func TestCapabilityByteLayout(t *testing.T) {
	frame := EncodeCapability(Capability{
		HardwareEncoder: true,
		Width:           1280,
		Height:          1024,
		TargetFPS:       30,
		DisplayCount:    1,
		EncoderName:     "mf",
	})
	payload := frame[HeaderSize:]

	want := []byte{
		0x01,       // flags: hardware encoder
		0x05, 0x00, // width 1280
		0x04, 0x00, // height 1024
		30, // fps
		1,  // displays
		2,  // name length
		'm', 'f',
	}
	if !bytes.Equal(payload, want) {
		t.Errorf("payload = % x, want % x", payload, want)
	}
}

// The name length is one byte, so a longer name must be truncated rather than wrapping it —
// a wrapped length makes the viewer read a short garbled string with no error.
func TestCapabilityTruncatesALongEncoderName(t *testing.T) {
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'x'
	}

	frame := EncodeCapability(Capability{EncoderName: string(long)})
	c, err := DecodeCapability(frame[HeaderSize:])
	if err != nil {
		t.Fatalf("DecodeCapability: %v", err)
	}
	if len(c.EncoderName) != 255 {
		t.Errorf("name length = %d, want 255", len(c.EncoderName))
	}
}

func TestDecodeCapabilityRejectsShortPayloads(t *testing.T) {
	if _, err := DecodeCapability([]byte{0, 0, 0, 0}); !errors.Is(err, ErrShortPayload) {
		t.Error("a 4-byte CAPABILITY was accepted")
	}
	// Declares a 10-byte name and supplies none.
	if _, err := DecodeCapability([]byte{0, 0, 0, 0, 0, 0, 0, 10}); !errors.Is(err, ErrShortPayload) {
		t.Error("a CAPABILITY with a truncated name was accepted")
	}
}

func TestVideoByteLayout(t *testing.T) {
	at := time.UnixMicro(0x0000_0102_0304_0506)

	frame := EncodeVideo(Video{
		Keyframe: true, Width: 1920, Height: 1080, CapturedAt: at,
		Bitstream: []byte{0x00, 0x00, 0x00, 0x01},
	})
	payload := frame[HeaderSize:]

	// Timestamp FIRST and the relay.
	want := []byte{
		0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, // capturedAt micros
		0x01,       // flags: keyframe
		0x07, 0x80, // width 1920
		0x04, 0x38, // height 1080
		0x00, 0x00, 0x00, 0x01, // bitstream
	}
	if !bytes.Equal(payload, want) {
		t.Errorf("payload = % x, want % x", payload, want)
	}
}

// The capture timestamp must survive unchanged. Restamping it at send time would hide the
// very latency it is there to measure.
func TestVideoPreservesTheCaptureTimestamp(t *testing.T) {
	at := time.Now().Add(-42 * time.Millisecond).Truncate(time.Microsecond)

	v, err := DecodeVideo(EncodeVideo(Video{CapturedAt: at, Bitstream: []byte{1}})[HeaderSize:])
	if err != nil {
		t.Fatalf("DecodeVideo: %v", err)
	}
	if !v.CapturedAt.Equal(at) {
		t.Errorf("CapturedAt = %v, want %v", v.CapturedAt, at)
	}
}

func TestDecodeVideoRejectsShortPayload(t *testing.T) {
	if _, err := DecodeVideo(make([]byte, 12)); !errors.Is(err, ErrShortPayload) {
		t.Error("a 12-byte VIDEO payload was accepted")
	}
}

// Input layouts must match useRdpInput.ts byte for byte. These are the frames the viewer
// SENDS, so the agent is the only side that validates them.
func inputHeader(t byte, at time.Time) []byte {
	h := make([]byte, 9)
	h[0] = t
	for i, shift := 0, 56; i < 8; i, shift = i+1, shift-8 {
		h[1+i] = byte(uint64(at.UnixMicro()) >> uint(shift))
	}
	return h
}

// Input layouts must match the media protocol. `down` comes AFTER the
// coordinates and the button, not before — a layout that puts it first still decodes to
// plausible values, so nothing errors and the desktop just misbehaves.
func TestDecodeInputKey(t *testing.T) {
	at := time.UnixMicro(1_700_000_000_000_000)
	// [eventType 1][ts 8][virtualKey 2][down 1] — 0x41 is 'A'.
	p := append(inputHeader(InputKey, at), 0x00, 0x41, 0x01)

	in, err := DecodeInput(p)
	if err != nil {
		t.Fatalf("DecodeInput: %v", err)
	}
	if in.VirtualKey != 0x41 || !in.Down {
		t.Errorf("got %+v, want a key-down for VK 0x41", in)
	}
	if !in.SentAt.Equal(at) {
		t.Errorf("SentAt = %v, want %v", in.SentAt, at)
	}
}

func TestDecodeInputPointerFieldOrder(t *testing.T) {
	// [eventType 1][ts 8][x 2][y 2][buttons 1][down 1]
	p := append(inputHeader(InputPointer, time.UnixMicro(1)),
		0x02, 0x00, // x = 512
		0x01, 0x00, // y = 256
		ButtonRight,
		0x01,
	)

	in, err := DecodeInput(p)
	if err != nil {
		t.Fatalf("DecodeInput: %v", err)
	}
	if in.X != 512 || in.Y != 256 {
		t.Errorf("coords = (%d,%d), want (512,256)", in.X, in.Y)
	}
	if in.Button != ButtonRight || !in.Down {
		t.Errorf("got %+v, want a right-button press", in)
	}
}

func TestDecodeInputMotion(t *testing.T) {
	p := append(inputHeader(InputMotion, time.UnixMicro(1)), 0x03, 0x20, 0x02, 0x58)

	in, err := DecodeInput(p)
	if err != nil {
		t.Fatalf("DecodeInput: %v", err)
	}
	if in.X != 800 || in.Y != 600 {
		t.Errorf("coords = (%d,%d), want (800,600)", in.X, in.Y)
	}
}

// Scroll deltas are SIGNED. Read as unsigned, a scroll-down of -3 becomes 65533 and the
// desktop jumps to the far end of the document.
func TestDecodeInputScrollIsSigned(t *testing.T) {
	p := append(inputHeader(InputScroll, time.UnixMicro(1)), 0x00, 0x00, 0xFF, 0xFD)

	in, err := DecodeInput(p)
	if err != nil {
		t.Fatalf("DecodeInput: %v", err)
	}
	if in.DY != -3 {
		t.Errorf("DY = %d, want -3; the delta is being read as unsigned", in.DY)
	}
}

func TestDecodeInputRejectsShortAndUnknown(t *testing.T) {
	at := time.UnixMicro(1)
	cases := [][]byte{
		{},
		{InputKey, 1},
		append(inputHeader(InputKey, at), 0x00), // key body too short
		append(inputHeader(InputPointer, at), 0, 0, 0, 0), // pointer body too short
		append(inputHeader(InputMotion, at), 0, 0),        // motion body too short
		append(inputHeader(InputScroll, at), 0, 0),        // scroll body too short
		append(inputHeader(0x99, at), 0, 0, 0, 0),         // unknown type
	}
	for _, p := range cases {
		if _, err := DecodeInput(p); err == nil {
			t.Errorf("accepted malformed input % x", p)
		}
	}
}

func TestLatencyAckCarriesFourValues(t *testing.T) {
	const nonce = uint64(0xDEADBEEFCAFEBABE)
	const viewerSent = uint64(1_700_000_000_123)
	agentRecv := time.UnixMilli(1_700_000_000_456)
	agentSend := time.UnixMilli(1_700_000_000_789)

	p := EncodeLatencyAck(nonce, viewerSent, agentRecv, agentSend)[HeaderSize:]

	// Four 8-byte values. Three would collapse network round-trip time and host
	// processing delay into one number, and a user could no longer tell a slow host
	// from a slow network.
	if len(p) != 32 {
		t.Fatalf("payload length = %d, want 32", len(p))
	}

	probe, err := DecodeLatencyProbe(p[:16])
	if err != nil {
		t.Fatalf("DecodeLatencyProbe: %v", err)
	}
	if probe.Nonce != nonce {
		t.Errorf("nonce = %#x, want %#x", probe.Nonce, nonce)
	}
	// Echoed unchanged: the viewer derives the clock offset from the difference between
	// its own clock and this value.
	if probe.ViewerSentMs != viewerSent {
		t.Errorf("echoed viewer time = %d, want %d unchanged", probe.ViewerSentMs, viewerSent)
	}
}

func TestNonceIsEightBytes(t *testing.T) {
	// A 4-byte nonce would shift every following field by four bytes, and the viewer would
	// read timestamps assembled from the wrong halves.
	big := uint64(1) << 40
	p := EncodeLatencyAck(big, 0, time.UnixMilli(0), time.UnixMilli(0))[HeaderSize:]

	probe, err := DecodeLatencyProbe(p[:16])
	if err != nil {
		t.Fatalf("DecodeLatencyProbe: %v", err)
	}
	if probe.Nonce != big {
		t.Errorf("nonce = %d, want %d; the field is narrower than 8 bytes", probe.Nonce, big)
	}
}

func TestDecodeLatencyProbeRejectsShortPayload(t *testing.T) {
	if _, err := DecodeLatencyProbe(make([]byte, 15)); !errors.Is(err, ErrShortPayload) {
		t.Error("a 15-byte LATENCY_PROBE was accepted")
	}
}

func TestDecodeResolutionRequest(t *testing.T) {
	w, h, err := DecodeResolutionRequest([]byte{0x05, 0x00, 0x04, 0x00})
	if err != nil {
		t.Fatalf("DecodeResolutionRequest: %v", err)
	}
	if w != 1280 || h != 1024 {
		t.Errorf("got %dx%d, want 1280x1024", w, h)
	}
	if _, _, err := DecodeResolutionRequest([]byte{1, 2}); !errors.Is(err, ErrShortPayload) {
		t.Error("a 2-byte RESOLUTION_REQUEST was accepted")
	}
}

// An ERROR frame reaches a browser, so its detail must stay free of anything
// diagnostic. The category itself is a single byte, checked in TestErrorByteLayout.
func TestErrorDetailIsSeparateFromTheCategory(t *testing.T) {
	frame, err := Decode(EncodeError(ErrCategoryCaptureFailure, "no display surface"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	cat, detail, err := DecodeError(frame.Payload)
	if err != nil {
		t.Fatalf("DecodeError: %v", err)
	}
	if cat != ErrCategoryCaptureFailure {
		t.Errorf("category = 0x%02x, want 0x04", cat)
	}
	if detail != "no display surface" {
		t.Errorf("detail = %q", detail)
	}
}

func TestMaxPayloadMatchesTheRelay(t *testing.T) {
	// the relay.MaxPayloadSize is 4 MiB. A larger cap here would let
	// the agent emit a frame the relay rejects, closing the session mid-stream.
	if MaxPayloadSize != 4<<20 {
		t.Errorf("MaxPayloadSize = %d, want 4 MiB", MaxPayloadSize)
	}
}

func TestEncodeDecodeCursorShape(t *testing.T) {
	in := Cursor{
		VisibleValid: true,
		Visible:      true,
		HasShape:     true,
		Width:        2, Height: 1,
		HotX: 1, HotY: 0,
		RGBA: []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	raw := EncodeCursor(in)
	f, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeCursor {
		t.Fatalf("type = 0x%02x, want CURSOR", f.Type)
	}
	out, err := DecodeCursor(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !out.HasShape || out.Width != 2 || out.Height != 1 || out.HotX != 1 {
		t.Fatalf("shape fields wrong: %+v", out)
	}
	if string(out.RGBA) != string(in.RGBA) {
		t.Fatalf("RGBA = %v, want %v", out.RGBA, in.RGBA)
	}
}

func TestEncodeDecodeCursorVisibilityOnly(t *testing.T) {
	raw := EncodeCursor(Cursor{VisibleValid: true, Visible: false})
	f, _ := Decode(raw)
	// A visibility-only update is tiny: one flags byte of payload.
	if len(f.Payload) != 1 {
		t.Fatalf("visibility-only payload = %d bytes, want 1", len(f.Payload))
	}
	out, err := DecodeCursor(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !out.VisibleValid || out.Visible || out.HasShape {
		t.Fatalf("unexpected: %+v", out)
	}
}

func TestDecodeCursorRejectsTruncatedBitmap(t *testing.T) {
	// hasShape flag + 9-byte header claiming 2x2 (16 bytes) but no pixels.
	p := []byte{cursorFlagHasShape, 0, 0, 0, 0, 0, 2, 0, 2}
	if _, err := DecodeCursor(p); err == nil {
		t.Fatal("expected an error for a truncated bitmap")
	}
}

func TestDecodeInputSASHasNoBody(t *testing.T) {
	// INPUT header (type + 8-byte timestamp), event type SAS, no body.
	p := make([]byte, inputHeaderSize)
	p[0] = InputSAS
	in, err := DecodeInput(p)
	if err != nil {
		t.Fatalf("SAS decode: %v", err)
	}
	if in.Type != InputSAS {
		t.Fatalf("type = 0x%02x, want SAS", in.Type)
	}
}

func TestClipboardRoundTripAndTruncation(t *testing.T) {
	raw := EncodeClipboard("hello")
	f, _ := Decode(raw)
	if f.Type != TypeClipboard {
		t.Fatalf("type = 0x%02x, want CLIPBOARD", f.Type)
	}
	if got := DecodeClipboard(f.Payload); got != "hello" {
		t.Fatalf("got %q, want hello", got)
	}
	// Oversize text is truncated, not rejected.
	big := make([]byte, MaxClipboardBytes+100)
	for i := range big {
		big[i] = 'a'
	}
	out := DecodeClipboard(big)
	if len(out) > MaxClipboardBytes {
		t.Fatalf("clipboard not truncated: %d bytes", len(out))
	}
}

func TestClipboardTruncationKeepsUTF8Whole(t *testing.T) {
	// Fill just over the cap, ending in a multi-byte rune straddling the boundary.
	b := make([]byte, 0, MaxClipboardBytes+4)
	for len(b) < MaxClipboardBytes-1 {
		b = append(b, 'a')
	}
	b = append(b, []byte("€")...) // 3-byte rune crossing the cap
	out := DecodeClipboard(b)
	if !utf8ValidString(out) {
		t.Fatalf("truncation split a rune: %q", out)
	}
}

func utf8ValidString(s string) bool {
	for _, r := range s {
		if r == '�' {
			return false
		}
	}
	return true
}

func TestDecodeDisplaySelect(t *testing.T) {
	idx, err := DecodeDisplaySelect([]byte{2})
	if err != nil || idx != 2 {
		t.Fatalf("idx=%d err=%v, want 2,nil", idx, err)
	}
	if _, err := DecodeDisplaySelect(nil); err == nil {
		t.Fatal("expected error for empty payload")
	}
}

func TestCapabilityCarriesDisplayCount(t *testing.T) {
	raw := EncodeCapability(Capability{Width: 1920, Height: 1080, TargetFPS: 30, DisplayCount: 3, EncoderName: "x"})
	f, _ := Decode(raw)
	cap, err := DecodeCapability(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if cap.DisplayCount != 3 {
		t.Fatalf("DisplayCount = %d, want 3", cap.DisplayCount)
	}
}
