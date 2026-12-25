// Package protocol implements the binary frame encoding/decoding
// for the WarnHack agent ↔ gateway WebSocket tunnel.
//
// Frame Layout:
//
//	┌──────────┬──────────┬──────────────┬─────────────┐
//	│ Type (1B)│ ChanID   │ Payload Len  │ Payload     │
//	│          │ (4B BE)  │ (4B BE)      │ (variable)  │
//	└──────────┴──────────┴──────────────┴─────────────┘
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Frame types — must match gateway expectations.
//
// The other side is AgentMessageType in the WarnHack backend, and the two must agree
// value for value — a frame type present on one side only is silently discarded by
// the other, which has happened before.
//
// 0x09 and 0x0F are the RDP signalling frames. They carry NO desktop pixels: video
// and input travel agent → the relay → browser, on the separate 0x20–0x2F media
// protocol, so a 30 fps stream never shares this socket with terminal traffic.
// 0x19 stays reserved for session recording.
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

	// File transfer frame types
	TypeFileList      byte = 0x10 // browser → agent: list directory
	TypeFileListResp  byte = 0x11 // agent → browser: directory listing
	TypeFileDownload  byte = 0x12 // browser → agent: download file
	TypeFileData      byte = 0x13 // agent → browser: file data chunk
	TypeFileUpload    byte = 0x14 // browser → agent: upload file chunk
	TypeFileUploadAck byte = 0x15 // agent → browser: upload acknowledgement
	TypeFileOp        byte = 0x16 // browser → agent: file operation (mkdir/rm/rename/chmod/stat)
	TypeFileOpResp    byte = 0x17 // agent → browser: file operation response

	// Audit / observability frame types (0x18+)
	TypeCommandEvent byte = 0x18 // agent → gateway: structured command audit record
	// 0x19 stays reserved for session recording.
	TypeExec         byte = 0x1A // gateway → agent: run a non-interactive command
	TypeExecResp     byte = 0x1B // agent → gateway: command result (exit code + output)
	TypePolicyUpdate byte = 0x1C // gateway → agent: updated command policy (rules/grants) for a user's live sessions
	TypeUpdateNow    byte = 0x1D // gateway → agent: check for a newer agent build right now; agent → gateway: the outcome
)

// HeaderSize is the fixed header length: 1 (type) + 4 (chanID) + 4 (payloadLen)
const HeaderSize = 9

// Frame represents a decoded binary frame.
type Frame struct {
	Type      byte
	ChannelID uint32
	Payload   []byte
}

var (
	ErrFrameTooShort = errors.New("frame too short: need at least 9 bytes")
	ErrPayloadSize   = errors.New("payload size mismatch")
)

// Encode serializes a Frame into a binary buffer.
func Encode(f *Frame) []byte {
	buf := make([]byte, HeaderSize+len(f.Payload))
	buf[0] = f.Type
	binary.BigEndian.PutUint32(buf[1:5], f.ChannelID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)
	return buf
}

// Decode parses a binary buffer into a Frame.
func Decode(data []byte) (*Frame, error) {
	if len(data) < HeaderSize {
		return nil, ErrFrameTooShort
	}
	payloadLen := binary.BigEndian.Uint32(data[5:9])
	if len(data) < HeaderSize+int(payloadLen) {
		return nil, fmt.Errorf("%w: expected %d, got %d", ErrPayloadSize, payloadLen, len(data)-HeaderSize)
	}
	return &Frame{
		Type:      data[0],
		ChannelID: binary.BigEndian.Uint32(data[1:5]),
		Payload:   data[HeaderSize : HeaderSize+payloadLen],
	}, nil
}

// TypeName returns a human-readable name for a frame type.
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
	case TypeExec:
		return "EXEC"
	case TypeExecResp:
		return "EXEC_RESPONSE"
	case TypePolicyUpdate:
		return "POLICY_UPDATE"
	case TypeUpdateNow:
		return "UPDATE_NOW"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", t)
	}
}
