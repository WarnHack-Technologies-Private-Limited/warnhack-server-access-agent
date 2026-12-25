package gateway

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

// ─── Frame type values ──────────────────────────────────────────────────────────
//
// Pinned as literals, not compared to each other. The whole failure mode this guards
// against is two implementations drifting apart, and a test that says
// TypeRDPOffer == TypeRDPOffer proves nothing. These numbers
// must equal AgentMessageType in
// the WarnHack backend and the constants in
// server-agent/internal/tunnel/protocol/protocol.go.
func TestFrameTypeValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  byte
		want byte
	}{
		{"OPEN_CHANNEL", TypeOpenChannel, 0x01},
		{"DATA", TypeData, 0x02},
		{"CLOSE_CHANNEL", TypeCloseChannel, 0x03},
		{"RESIZE", TypeResize, 0x04},
		{"HEARTBEAT", TypeHeartbeat, 0x05},
		{"ERROR", TypeError, 0x06},
		{"ACK", TypeACK, 0x07},
		{"METRICS", TypeMetrics, 0x08},
		{"RDP_STATUS", TypeRDPStatus, 0x09},
		{"DIRECT_AUTH", TypeDirectAuth, 0x0A},
		{"DIRECT_OFFER", TypeDirectOffer, 0x0B},
		{"DIRECT_READY", TypeDirectReady, 0x0C},
		{"RESUME_CHANNEL", TypeResumeChannel, 0x0D},
		{"DIRECT_CONTROL", TypeDirectControl, 0x0E},
		{"RDP_OFFER", TypeRDPOffer, 0x0F},
		{"FILE_LIST", TypeFileList, 0x10},
		{"FILE_LIST_RESPONSE", TypeFileListResp, 0x11},
		{"FILE_DOWNLOAD", TypeFileDownload, 0x12},
		{"FILE_DATA", TypeFileData, 0x13},
		{"FILE_UPLOAD", TypeFileUpload, 0x14},
		{"FILE_UPLOAD_ACK", TypeFileUploadAck, 0x15},
		{"FILE_OP", TypeFileOp, 0x16},
		{"FILE_OP_RESPONSE", TypeFileOpResp, 0x17},
		{"COMMAND_EVENT", TypeCommandEvent, 0x18},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = 0x%02x, want 0x%02x", tc.name, tc.got, tc.want)
		}
	}
}

// Every gateway frame must stay below the media band. A collision would be decoded by
// whichever protocol received it, with no error on either side.
func TestEveryGatewayFrameIsBelowTheMediaBand(t *testing.T) {
	all := []byte{
		TypeOpenChannel, TypeData, TypeCloseChannel, TypeResize, TypeHeartbeat,
		TypeError, TypeACK, TypeMetrics, TypeRDPStatus, TypeDirectAuth,
		TypeDirectOffer, TypeDirectReady, TypeResumeChannel, TypeDirectControl,
		TypeRDPOffer, TypeFileList, TypeFileListResp, TypeFileDownload, TypeFileData,
		TypeFileUpload, TypeFileUploadAck, TypeFileOp, TypeFileOpResp, TypeCommandEvent,
	}
	for _, ft := range all {
		if ft >= MediaBandStart {
			t.Errorf("%s = 0x%02x is inside the 0x20-0x2F media band", TypeName(ft), ft)
		}
	}
	if MediaBandStart != 0x20 {
		t.Errorf("MediaBandStart = 0x%02x, want 0x20", MediaBandStart)
	}
}

// ─── Header layout, asserted byte by byte ───────────────────────────────────────

func TestEncodeProducesTheSpecifiedBytes(t *testing.T) {
	got, err := Encode(&Frame{
		Type:      TypeRDPStatus,
		ChannelID: 0x01020304,
		Payload:   []byte("hi"),
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := []byte{
		0x09,                   // type
		0x01, 0x02, 0x03, 0x04, // channel id, big-endian
		0x00, 0x00, 0x00, 0x02, // payload length, big-endian
		'h', 'i',
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Encode =\n %x\nwant\n %x", got, want)
	}
}

// Big-endian, everywhere, always. A little-endian length would make a 2-byte payload
// read as 33,554,432 bytes.
func TestMultiByteFieldsAreBigEndian(t *testing.T) {
	got, err := Encode(&Frame{Type: TypeHeartbeat, ChannelID: 1, Payload: make([]byte, 256)})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(got[1:5], []byte{0x00, 0x00, 0x00, 0x01}) {
		t.Errorf("channel id bytes = %x, want 00000001", got[1:5])
	}
	if !bytes.Equal(got[5:9], []byte{0x00, 0x00, 0x01, 0x00}) {
		t.Errorf("length bytes = %x, want 00000100 for 256", got[5:9])
	}
}

func TestHeaderSizeIsNine(t *testing.T) {
	if HeaderSize != 9 {
		t.Fatalf("HeaderSize = %d, want 9", HeaderSize)
	}
}

func TestEncodeRefusesAMediaBandType(t *testing.T) {
	if _, err := Encode(&Frame{Type: 0x22}); !errors.Is(err, ErrMediaBandFrame) {
		t.Errorf("Encode(0x22) error = %v, want ErrMediaBandFrame", err)
	}
}

func TestDecodeRejectsMalformedFrames(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want error
	}{
		{"empty", nil, ErrFrameTooShort},
		{"header only minus one", make([]byte, 8), ErrFrameTooShort},
		{
			"payload shorter than declared",
			[]byte{0x05, 0, 0, 0, 0, 0, 0, 0, 0x10, 'a'},
			ErrPayloadSize,
		},
		{
			"trailing bytes past the declared payload",
			[]byte{0x05, 0, 0, 0, 0, 0, 0, 0, 0x01, 'a', 'b'},
			ErrTrailingGarbage,
		},
		{
			"declared length above the cap",
			[]byte{0x05, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff},
			ErrPayloadTooLong,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Decode(tc.in); !errors.Is(err, tc.want) {
				t.Errorf("Decode error = %v, want %v", err, tc.want)
			}
		})
	}
}

// A zero-length payload is legitimate — it is exactly what a heartbeat is.
func TestDecodeAcceptsAnEmptyPayload(t *testing.T) {
	f, err := Decode([]byte{TypeHeartbeat, 0, 0, 0, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if f.Type != TypeHeartbeat || len(f.Payload) != 0 {
		t.Errorf("got type 0x%02x with %d payload bytes, want heartbeat with 0", f.Type, len(f.Payload))
	}
}

// The payload must be a copy. If it aliased the input, a caller reusing its read
// buffer would silently corrupt a frame it had already handed on.
func TestDecodeCopiesThePayload(t *testing.T) {
	buf := []byte{TypeRDPOffer, 0, 0, 0, 0, 0, 0, 0, 0x01, 'x'}
	f, err := Decode(buf)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	buf[9] = 'y'
	if f.Payload[0] != 'x' {
		t.Error("mutating the source buffer changed the decoded payload: Decode returned a view, not a copy")
	}
}

func TestEncodeHeartbeatIsAnEmptyControlFrame(t *testing.T) {
	got := EncodeHeartbeat()
	want := []byte{0x05, 0, 0, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(got, want) {
		t.Errorf("EncodeHeartbeat = %x, want %x", got, want)
	}
}

// ─── Cross-language signature vector ───────────────────────────────────────────
//
// These constants were produced by Node, the language of the gateway, with a random key:
// HMAC-SHA256 over "<timestamp>:<nonce>:<hex frame>", and the wrapper around it.
//
// This is the test that matters. A Go-only round trip would pass just as happily with
// the wrong message format, the wrong hash, or the payload signed instead of the whole
// frame — and the symptom in production is every RDP_OFFER silently dropped.
const (
	vectorSigningKeyHex = "6f4e3f9f29a7805df869c53faa274e804fbbb5cf542c6130cc328a9d3cd80771"
	vectorSignature     = "b16e952119c4d6b9eca3f5c453193a1c009f64207693b5eaa506ac4ebbc7622b"
	vectorTimestamp     = int64(1767225600000)
	vectorNonce         = "11111111-2222-3333-4444-555555555555"
	vectorFrameHex      = "0f000000000000007a7b2273657373696f6e4964223a22736573732d31222c" +
		"2272656c6179546f6b656e223a22746f6b2d31222c2272656c617955726c223a227773733a2f2f" +
		"72656c61792e6578616d706c65222c227175616c697479507265736574223a2262616c616e6365" +
		"64222c2265787069726573496e536563223a3930307d"
	vectorWrapperHex = "000000997b227369676e6174757265223a226231366539353231313963346436" +
		"6239656361336635633435333139336131633030396636343230373639336235" +
		"656161353036616334656262633736323262222c2274696d657374616d70223a" +
		"313736373232353630303030302c226e6f6e6365223a2231313131313131312d" +
		"323232322d333333332d343434342d353535353535353535353535227d" + vectorFrameHex
)

// verifierAtVectorTime builds a verifier whose clock sits at the vector's timestamp, so
// the fixed signature is inside the freshness window without the test sleeping or the
// vector expiring in 2027.
func verifierAtVectorTime(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(vectorSigningKeyHex)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.now = func() time.Time { return time.UnixMilli(vectorTimestamp) }
	return v
}

func TestVerifyAcceptsASignatureProducedByTheBackendAlgorithm(t *testing.T) {
	frame, err := hex.DecodeString(vectorFrameHex)
	if err != nil {
		t.Fatalf("bad vector: %v", err)
	}
	v := verifierAtVectorTime(t)

	err = v.Verify(&SignatureEnvelope{
		Signature: vectorSignature,
		Timestamp: vectorTimestamp,
		Nonce:     vectorNonce,
	}, frame)
	if err != nil {
		t.Fatalf("Verify rejected a signature the backend produced: %v", err)
	}
}

// The whole signed wrapper, end to end: length prefix, envelope JSON, inner frame.
func TestVerifyAndDecodeHandlesTheFullSignedWrapper(t *testing.T) {
	wrapper, err := hex.DecodeString(vectorWrapperHex)
	if err != nil {
		t.Fatalf("bad vector: %v", err)
	}
	v := verifierAtVectorTime(t)

	frame, err := v.VerifyAndDecode(wrapper)
	if err != nil {
		t.Fatalf("VerifyAndDecode: %v", err)
	}
	if frame.Type != TypeRDPOffer {
		t.Errorf("frame type = 0x%02x, want RDP_OFFER 0x0f", frame.Type)
	}

	offer, err := DecodeRdpOffer(frame.Payload)
	if err != nil {
		t.Fatalf("DecodeRdpOffer: %v", err)
	}
	if offer.SessionID != "sess-1" {
		t.Errorf("sessionId = %q, want sess-1", offer.SessionID)
	}
	if offer.RelayURL != "wss://relay.example" {
		t.Errorf("relayUrl = %q", offer.RelayURL)
	}
	if offer.ExpiresInSec != 900 {
		t.Errorf("expiresInSec = %d, want 900", offer.ExpiresInSec)
	}
}

// Signing covers the whole inner frame, header included. If only the payload were
// signed, a frame could be relabelled from RDP_STATUS to RDP_OFFER without breaking the
// signature.
func TestSignatureCoversTheFrameHeaderNotJustThePayload(t *testing.T) {
	frame, _ := hex.DecodeString(vectorFrameHex)
	tampered := make([]byte, len(frame))
	copy(tampered, frame)
	tampered[0] = TypeDirectOffer // change only the type byte

	v := verifierAtVectorTime(t)
	err := v.Verify(&SignatureEnvelope{
		Signature: vectorSignature,
		Timestamp: vectorTimestamp,
		Nonce:     vectorNonce,
	}, tampered)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Errorf("altering the frame type gave error %v, want ErrSignatureMismatch", err)
	}
}

func TestVerifyRejectsAReplayedNonce(t *testing.T) {
	frame, _ := hex.DecodeString(vectorFrameHex)
	v := verifierAtVectorTime(t)
	env := &SignatureEnvelope{Signature: vectorSignature, Timestamp: vectorTimestamp, Nonce: vectorNonce}

	if err := v.Verify(env, frame); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if err := v.Verify(env, frame); !errors.Is(err, ErrNonceReplay) {
		t.Errorf("second Verify error = %v, want ErrNonceReplay", err)
	}
}

// A failed verification must not consume the nonce. Otherwise anyone able to reach the
// socket could pre-burn nonces and deny real sessions.
func TestAFailedVerificationDoesNotConsumeTheNonce(t *testing.T) {
	frame, _ := hex.DecodeString(vectorFrameHex)
	v := verifierAtVectorTime(t)

	bad := &SignatureEnvelope{Signature: "00", Timestamp: vectorTimestamp, Nonce: vectorNonce}
	if err := v.Verify(bad, frame); !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("expected a mismatch, got %v", err)
	}

	good := &SignatureEnvelope{Signature: vectorSignature, Timestamp: vectorTimestamp, Nonce: vectorNonce}
	if err := v.Verify(good, frame); err != nil {
		t.Errorf("the legitimate frame was refused after a forgery attempt burned its nonce: %v", err)
	}
}

func TestVerifyRejectsStaleAndFutureFrames(t *testing.T) {
	frame, _ := hex.DecodeString(vectorFrameHex)

	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{"too old", MaxSignatureAge + time.Minute},
		{"too far in the future", -(MaxSignatureAge + time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewVerifier(vectorSigningKeyHex)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			v.now = func() time.Time { return time.UnixMilli(vectorTimestamp).Add(tc.offset) }

			err = v.Verify(&SignatureEnvelope{
				Signature: vectorSignature, Timestamp: vectorTimestamp, Nonce: vectorNonce,
			}, frame)
			if !errors.Is(err, ErrSignatureStale) {
				t.Errorf("error = %v, want ErrSignatureStale", err)
			}
		})
	}
}

// An agent with no signing key must fail loudly at construction, not silently accept
// everything or silently reject everything.
func TestNewVerifierRequiresAKey(t *testing.T) {
	if _, err := NewVerifier(""); !errors.Is(err, ErrNoSigningKey) {
		t.Errorf("NewVerifier(\"\") error = %v, want ErrNoSigningKey", err)
	}
	if _, err := NewVerifier("not-hex!"); err == nil {
		t.Error("NewVerifier accepted a non-hex key")
	}
}

func TestParseSignedFrameRejectsMalformedWrappers(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
	}{
		{"shorter than the length prefix", []byte{0x00, 0x00}},
		{"zero header length", []byte{0, 0, 0, 0, 'x'}},
		{"header length beyond the buffer", []byte{0, 0, 0, 0x40, 'x'}},
		{"header length above the cap", []byte{0xff, 0xff, 0xff, 0xff}},
		{"envelope is not JSON", append([]byte{0, 0, 0, 3}, []byte("abc")...)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParseSignedFrame(tc.in); err == nil {
				t.Error("ParseSignedFrame accepted a malformed wrapper")
			}
		})
	}
}

// An envelope missing its signature must be refused at parse time. Letting it through
// with an empty signature would reach the HMAC compare, which is a worse place to
// discover it.
func TestParseSignedFrameRequiresSignatureAndNonce(t *testing.T) {
	env := []byte(`{"timestamp":1,"nonce":"n"}`) // no signature
	buf := make([]byte, 4+len(env))
	buf[3] = byte(len(env))
	copy(buf[4:], env)

	if _, _, err := ParseSignedFrame(buf); err == nil {
		t.Error("accepted an envelope with no signature")
	}
}
