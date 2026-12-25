package direct

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Bridge manages a direct TLS connection to the server agent and
// pipes data bidirectionally. Same interface as ssh.Bridge (Write, Resize, Close).
type Bridge struct {
	conn      net.Conn
	channelID uint32
	writeMu   sync.Mutex // one frame at a time
	closed    atomic.Bool
}

// DataCallback is called when the server agent sends terminal output.
type DataCallback func(data []byte)

// NewBridge creates a bridge over an established direct connection.
// Starts a read loop that calls onData for terminal output and onClose when done.
// shellExited tells the end of the shell from a lost connection.
func NewBridge(conn net.Conn, channelID uint32, onData DataCallback, onClose func(shellExited bool)) *Bridge {
	b := &Bridge{
		conn:      conn,
		channelID: channelID,
	}

	// Read loop: server agent → browser (via onData callback)
	go func() {
		shellExited := false
		defer func() { onClose(shellExited) }()
		buf := make([]byte, 131072) // 128KB read buffer (FILE_DATA frames can be up to ~65KB payload)
		header := make([]byte, frameHeaderSize)
		for {
			if _, err := io.ReadFull(conn, header); err != nil {
				if !b.closed.Load() {
					slog.Debug("Direct bridge read ended", "error", err)
				}
				return
			}

			frameType := header[0]
			payloadLen := int(header[5])<<24 | int(header[6])<<16 | int(header[7])<<8 | int(header[8])

			if payloadLen <= 0 || payloadLen > len(buf) {
				if frameType == TypeCloseChannel {
					shellExited = true
					return
				}
				if payloadLen > 0 {
					io.CopyN(io.Discard, conn, int64(payloadLen))
				}
				continue
			}

			if _, err := io.ReadFull(conn, buf[:payloadLen]); err != nil {
				return
			}

			switch frameType {
			case TypeData:
				data := make([]byte, payloadLen)
				copy(data, buf[:payloadLen])
				onData(data)
			case TypeCloseChannel:
				shellExited = true
				return
			case TypeError:
				slog.Warn("Direct bridge: server error", "msg", string(buf[:payloadLen]))
				return
			default:
				// Forward file response frames (0x11, 0x13, 0x15, 0x17) and any
				// other unknown frames as raw binary to the browser
				if frameType >= 0x10 && frameType <= 0x17 {
					raw := make([]byte, frameHeaderSize+payloadLen)
					copy(raw, header)
					copy(raw[frameHeaderSize:], buf[:payloadLen])
					onData(raw)
				}
			}
		}
	}()

	return b
}

// send writes one frame. It must not wait for good: whoever closes the session
// would wait with it.
func (b *Bridge) send(frame []byte) error {
	if b.closed.Load() {
		return fmt.Errorf("bridge closed")
	}
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	_ = b.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := b.conn.Write(frame)
	if err != nil {
		b.conn.Close() // a partly written frame cannot be continued
	}
	return err
}

// Write sends keyboard input to the server agent via DATA frame.
func (b *Bridge) Write(data []byte) error {
	return b.send(encodeFrame(TypeData, b.channelID, data))
}

// WriteRaw sends a pre-encoded binary frame to the server agent.
// Used for forwarding file transfer frames from the browser.
func (b *Bridge) WriteRaw(data []byte) error { return b.send(data) }

// Resize sends a terminal resize to the server agent.
func (b *Bridge) Resize(cols, rows int) error {
	payload, _ := json.Marshal(map[string]int{"cols": cols, "rows": rows})
	return b.send(encodeFrame(TypeResize, b.channelID, payload))
}

// Close tears down the direct bridge, also while a write is stuck.
func (b *Bridge) Close() {
	if !b.closed.CompareAndSwap(false, true) {
		return
	}
	if b.writeMu.TryLock() {
		_ = b.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = b.conn.Write(encodeFrame(TypeCloseChannel, b.channelID, nil))
		b.writeMu.Unlock()
	}
	b.conn.Close()
	slog.Info("Direct bridge closed")
}
