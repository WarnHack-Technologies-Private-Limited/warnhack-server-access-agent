package server

import "encoding/binary"

type messageKind int

const (
	terminalInput messageKind = iota
	fileFrame
	brokenFileFrame
)

// classify tells keystrokes from file transfer frames. Both arrive as binary
// messages, and the frame types 0x10 to 0x17 are also the keys Ctrl+P to Ctrl+W,
// so the first byte alone does not decide: it used to, and those keys never
// reached the shell.
//
//	[type 1B][channel 4B BE][payload length 4B BE][payload]
//
// Text cannot look like a frame: its length field would mean 150 MB or more.
func classify(data []byte) messageKind {
	const header = 9
	if len(data) == 0 || data[0] < 0x10 || data[0] > 0x17 {
		return terminalInput
	}
	if len(data) >= header && uint64(binary.BigEndian.Uint32(data[5:header])) == uint64(len(data)-header) {
		return fileFrame
	}
	// The channel number begins with a zero byte, which no key or paste puts
	// there. File content must not end up on a command line.
	if len(data) >= 5 && data[1] == 0 {
		return brokenFileFrame
	}
	return terminalInput
}
