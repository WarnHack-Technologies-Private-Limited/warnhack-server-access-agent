// Package gateway implements the agent side of the WarnHack agent ↔ gateway control
// protocol: the binary frame codec, signed-frame verification, and the JSON payloads
// of the two RDP signalling frames.
//
// This is the 0x01–0x18 band and is a different protocol from internal/media's
// 0x20–0x2F band. The two never share a socket: control signalling goes to the
// backend gateway, desktop media goes to the relay. Mixing them up is
// easy because both use a 9-byte header with the same shape, so every exported
// symbol here says "gateway" and every one there says "media".
//
// Frame layout, identical to server-agent/internal/tunnel/protocol:
//
//	┌──────────┬──────────┬──────────────┬─────────────┐
//	│ Type (1B)│ ChanID   │ Payload Len  │ Payload     │
//	│          │ (4B BE)  │ (4B BE)      │ (variable)  │
//	└──────────┴──────────┴──────────────┴─────────────┘
//
// There are two other implementations:
// server-agent/internal/tunnel/protocol/protocol.go and AgentMessageType in
// the WarnHack backend. All three must agree value for value — a frame
// type present on one side only is silently discarded by the other, which has
// happened before.
package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Frame types.
//
// The full set is mirrored here, not just the three this agent handles, because this
// is an enumeration of a shared protocol rather than a claim about capability. A
// partial copy is worse than a complete one: the next person adding a frame type has
// no way to see which values are already taken, and a
// test on the gateway's side can compare a complete list.
//
// What this agent acts on is in control.handleFrame. Everything else is decoded far
// enough to be recognised and then ignored, so an unexpected PTY frame produces a
// clear log line instead of a decode error.
const (
	TypeOpenChannel   byte = 0x01 // gateway → agent: open a PTY
	TypeData          byte = 0x02 // bidirectional: terminal data
	TypeCloseChannel  byte = 0x03 // bidirectional: close channel
	TypeResize        byte = 0x04 // gateway → agent: resize PTY
	TypeHeartbeat     byte = 0x05 // bidirectional: keepalive
	TypeError         byte = 0x06 // agent → gateway: error
	TypeACK           byte = 0x07 // agent → gateway: acknowledgement
	TypeMetrics       byte = 0x08 // agent → gateway: server metrics
	TypeRDPStatus     byte = 0x09 // agent → gateway: RDP session progress + encoder capability
	TypeDirectAuth    byte = 0x0A // local agent → server agent: direct session auth
	TypeDirectOffer   byte = 0x0B // gateway → agent: incoming direct session offer
	TypeDirectReady   byte = 0x0C // agent → gateway: direct listener ready
	TypeResumeChannel byte = 0x0D // gateway → agent: resume existing PTY channel
	TypeDirectControl byte = 0x0E // gateway → agent: enable/disable direct listener
	TypeRDPOffer      byte = 0x0F // gateway → agent: join an RDP session on the relay

	TypeFileList      byte = 0x10 // browser → agent: list directory
	TypeFileListResp  byte = 0x11 // agent → browser: directory listing
	TypeFileDownload  byte = 0x12 // browser → agent: download file
	TypeFileData      byte = 0x13 // agent → browser: file data chunk
	TypeFileUpload    byte = 0x14 // browser → agent: upload file chunk
	TypeFileUploadAck byte = 0x15 // agent → browser: upload acknowledgement
	TypeFileOp        byte = 0x16 // browser → agent: file operation
	TypeFileOpResp    byte = 0x17 // agent → browser: file operation response

	TypeCommandEvent byte = 0x18 // agent → gateway: structured command audit record
	// 0x19 stays reserved for session recording.
	TypeExec     byte = 0x1A // gateway → agent: run a non-interactive command
	TypeExecResp byte = 0x1B // agent → gateway: command result (exit code + output)
	// Live-terminal command policy updates. The Windows agent never
	// spawns a bash policy trap, but the constants must stay in value parity with
	// the gateway: the frame-contract test enforces it, and a drift here has
	// masked missing frames before.
	TypePolicyUpdate byte = 0x1C // gateway → agent: updated command policy (rules/grants) for a user's live sessions
	// "Update all agents now". This agent has no updater and says so.
	TypeUpdateNow byte = 0x1D // bidirectional: check for an update now, and the report about it
)

// MediaBandStart is the first frame type belonging to the RDP media protocol.
//
// A gateway frame at or above this value is a protocol error: the two bands share no
// decoder that would notice the collision, so this package refuses to encode one
// rather than putting a frame on the wire that the relay would misread.
const MediaBandStart byte = 0x20

// HeaderSize is the fixed header length: 1 (type) + 4 (chanID) + 4 (payloadLen).
const HeaderSize = 9

// MaxPayloadSize bounds a single gateway frame payload.
//
// Gateway control payloads are small JSON documents; the largest realistic one is an
// RDP_OFFER at a few hundred bytes. The cap exists so a corrupt or hostile length
// prefix cannot make the agent allocate arbitrarily before it has verified anything.
const MaxPayloadSize = 1 << 20 // 1 MiB

// ControlChannel is the channel id used for frames that are not bound to a PTY.
// RDP signalling is session-scoped rather than channel-scoped, so both RDP frames
// travel on it — the gateway sends RDP_OFFER on channel '0'.
const ControlChannel uint32 = 0

var (
	ErrFrameTooShort   = errors.New("gateway frame too short: need at least 9 bytes")
	ErrPayloadSize     = errors.New("gateway frame payload size mismatch")
	ErrPayloadTooLong  = errors.New("gateway frame payload exceeds the maximum size")
	ErrMediaBandFrame  = errors.New("frame type belongs to the RDP media band, not the gateway band")
	ErrTrailingGarbage = errors.New("gateway frame has trailing bytes after the payload")
)

// Frame is a decoded gateway frame.
type Frame struct {
	Type      byte
	ChannelID uint32
	Payload   []byte
}

// Encode serialises a frame.
//
// Refuses a media-band type: this is the only place the agent can catch that mistake
// before it reaches the wire, and the symptom otherwise is a frame the relay parses
// as something entirely different.
func Encode(f *Frame) ([]byte, error) {
	if f.Type >= MediaBandStart {
		return nil, fmt.Errorf("%w: 0x%02x", ErrMediaBandFrame, f.Type)
	}
	if len(f.Payload) > MaxPayloadSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrPayloadTooLong, len(f.Payload), MaxPayloadSize)
	}
	buf := make([]byte, HeaderSize+len(f.Payload))
	buf[0] = f.Type
	binary.BigEndian.PutUint32(buf[1:5], f.ChannelID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)
	return buf, nil
}

// Decode parses a gateway frame.
//
// The payload is copied rather than returned as a view into data. server-agent's
// equivalent returns a view, which is safe there because of how it consumes frames;
// here the caller hands the buffer to a JSON decoder and to a signature verifier, and
// a view would make the lifetime of that buffer part of this package's contract for
// no measurable gain — these payloads are hundreds of bytes.
//
// A length prefix shorter than the remaining bytes is rejected rather than tolerated.
// Silently ignoring trailing bytes would let a sender smuggle data past a verifier
// that signed only the declared payload.
func Decode(data []byte) (*Frame, error) {
	if len(data) < HeaderSize {
		return nil, ErrFrameTooShort
	}
	payloadLen := binary.BigEndian.Uint32(data[5:9])
	if payloadLen > MaxPayloadSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrPayloadTooLong, payloadLen, MaxPayloadSize)
	}
	if len(data) < HeaderSize+int(payloadLen) {
		return nil, fmt.Errorf("%w: declared %d, have %d", ErrPayloadSize, payloadLen, len(data)-HeaderSize)
	}
	if len(data) > HeaderSize+int(payloadLen) {
		return nil, fmt.Errorf("%w: declared %d, have %d", ErrTrailingGarbage, payloadLen, len(data)-HeaderSize)
	}

	payload := make([]byte, payloadLen)
	copy(payload, data[HeaderSize:HeaderSize+int(payloadLen)])

	return &Frame{
		Type:      data[0],
		ChannelID: binary.BigEndian.Uint32(data[1:5]),
		Payload:   payload,
	}, nil
}

// TypeName returns a readable name, for logs.
func TypeName(t byte) string {
	switch t {
	case TypeOpenChannel:
		return "OPEN_CHANNEL"
	case TypeData:
		return "DATA"
	case TypeCloseChannel:
		return "CLOSE_CHANNEL"
	case TypeResize:
		return "RESIZE"
	case TypeHeartbeat:
		return "HEARTBEAT"
	case TypeError:
		return "ERROR"
	case TypeACK:
		return "ACK"
	case TypeMetrics:
		return "METRICS"
	case TypeRDPStatus:
		return "RDP_STATUS"
	case TypeDirectAuth:
		return "DIRECT_AUTH"
	case TypeDirectOffer:
		return "DIRECT_OFFER"
	case TypeDirectReady:
		return "DIRECT_READY"
	case TypeResumeChannel:
		return "RESUME_CHANNEL"
	case TypeDirectControl:
		return "DIRECT_CONTROL"
	case TypeRDPOffer:
		return "RDP_OFFER"
	case TypeFileList:
		return "FILE_LIST"
	case TypeFileListResp:
		return "FILE_LIST_RESPONSE"
	case TypeFileDownload:
		return "FILE_DOWNLOAD"
	case TypeFileData:
		return "FILE_DATA"
	case TypeFileUpload:
		return "FILE_UPLOAD"
	case TypeFileUploadAck:
		return "FILE_UPLOAD_ACK"
	case TypeFileOp:
		return "FILE_OP"
	case TypeFileOpResp:
		return "FILE_OP_RESPONSE"
	case TypeCommandEvent:
		return "COMMAND_EVENT"
	case TypeUpdateNow:
		return "UPDATE_NOW"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", t)
	}
}

// EncodeHeartbeat builds the keepalive frame: channel 0, no payload.
//
// How often is the control loop's business, not this function's; what
// matters here is that the frame carries nothing. The gateway records receipt and
// sends no reply, so a payload would be invented data that nothing reads.
func EncodeHeartbeat() []byte {
	b, err := Encode(&Frame{Type: TypeHeartbeat, ChannelID: ControlChannel})
	if err != nil {
		// Unreachable: a fixed type below the media band with an empty payload cannot
		// fail either check. Panicking beats returning an error the caller would have
		// to handle on every heartbeat for a condition that cannot arise.
		panic("gateway: encoding a heartbeat failed: " + err.Error())
	}
	return b
}
