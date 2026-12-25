// Package direct implements the direct TLS connection from local agent
// to server agent, bypassing the backend data plane.
//
// SECURITY:
//   - TLS-only connection to server agent
//   - Server cert fingerprint verified against signed config
//   - Direct session token sent via DIRECT_AUTH frame (never in URL)
//   - 5-second connect timeout with automatic fallback to SSH
package direct

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	nethttp "net/http"
	"strings"
	"sync"
	"time"

	wslib "github.com/gorilla/websocket"
)

const (
	connectTimeout  = 5 * time.Second
	relayACKTimeout = 30 * time.Second // Relay ACK takes longer: server agent must receive DIRECT_OFFER, refresh token, connect, open PTY, send ACK
	frameHeaderSize = 9                // 1 (type) + 4 (chanID BE) + 4 (payloadLen BE)
)

// Frame type constants (must match server agent protocol)
const (
	TypeData         byte = 0x02
	TypeCloseChannel byte = 0x03
	TypeResize       byte = 0x04
	TypeError        byte = 0x06
	TypeACK          byte = 0x07
	TypeDirectAuth   byte = 0x0A
)

// Config holds the direct connection parameters from the backend.
type Config struct {
	SessionID            string
	DirectToken          string
	ServerAgentHost      string
	ServerAgentPort      int
	ServerAgentCertFP    string // SHA-256 hex fingerprint
	FallbackSessionToken string
	RevocationCheckURL   string
}

// Connect establishes a direct TLS connection to the server agent.
// Returns the raw TLS connection and the assigned channel ID on success.
// On failure, the caller should fall back to SSH mode.
func Connect(cfg *Config, cols, rows int) (net.Conn, uint32, error) {
	addr := net.JoinHostPort(cfg.ServerAgentHost, fmt.Sprintf("%d", cfg.ServerAgentPort))
	slog.Info("Direct connect: dialing server agent", "addr", addr)

	// TLS config with server cert fingerprint verification
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // We verify fingerprint manually below
		MinVersion:         tls.VersionTLS12,
	}

	dialer := &net.Dialer{Timeout: connectTimeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		return nil, 0, fmt.Errorf("TLS dial %s: %w", addr, err)
	}

	// SECURITY: Always verify server agent's TLS cert fingerprint
	if cfg.ServerAgentCertFP == "" {
		conn.Close()
		return nil, 0, fmt.Errorf("server agent cert fingerprint not provided — refusing connection")
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		conn.Close()
		return nil, 0, fmt.Errorf("server agent presented no certificate")
	}
	digest := sha256.Sum256(certs[0].Raw)
	actual := hex.EncodeToString(digest[:])
	if actual != cfg.ServerAgentCertFP {
		conn.Close()
		return nil, 0, fmt.Errorf("cert fingerprint mismatch: expected %s, got %s", cfg.ServerAgentCertFP, actual)
	}
	slog.Info("Direct connect: server cert fingerprint verified")

	// OPTIMIZATION: Disable Nagle and increase TCP buffers for low-latency keystrokes
	if tcpConn, ok := conn.NetConn().(*net.TCPConn); ok {
		detectDeadPeer(tcpConn)
		_ = tcpConn.SetNoDelay(true)
		_ = tcpConn.SetReadBuffer(256 * 1024)  // 256KB
		_ = tcpConn.SetWriteBuffer(256 * 1024) // 256KB
	}

	// Send DIRECT_AUTH frame
	authPayload, _ := json.Marshal(map[string]interface{}{
		"sessionId":   cfg.SessionID,
		"directToken": cfg.DirectToken,
		"cols":        cols,
		"rows":        rows,
	})

	authFrame := encodeFrame(TypeDirectAuth, 0, authPayload)
	conn.SetWriteDeadline(time.Now().Add(connectTimeout))
	if _, err := conn.Write(authFrame); err != nil {
		conn.Close()
		return nil, 0, fmt.Errorf("send DIRECT_AUTH: %w", err)
	}

	// Wait for ACK or ERROR
	conn.SetReadDeadline(time.Now().Add(connectTimeout))
	header := make([]byte, frameHeaderSize)
	if _, err := io.ReadFull(conn, header); err != nil {
		conn.Close()
		return nil, 0, fmt.Errorf("read response header: %w", err)
	}

	frameType := header[0]
	channelID := uint32(header[1])<<24 | uint32(header[2])<<16 | uint32(header[3])<<8 | uint32(header[4])
	payloadLen := int(header[5])<<24 | int(header[6])<<16 | int(header[7])<<8 | int(header[8])

	if payloadLen > 0 && payloadLen <= 8192 {
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			conn.Close()
			return nil, 0, fmt.Errorf("read response payload: %w", err)
		}

		if frameType == TypeError {
			conn.Close()
			return nil, 0, fmt.Errorf("server agent rejected: %s", string(payload))
		}
	}

	if frameType != TypeACK {
		conn.Close()
		return nil, 0, fmt.Errorf("unexpected response frame type: 0x%02x", frameType)
	}

	// Clear deadlines for data phase
	conn.SetReadDeadline(time.Time{})
	conn.SetWriteDeadline(time.Time{})

	slog.Info("Direct connect: session established",
		"sessionId", cfg.SessionID,
		"channelId", channelID,
		"addr", addr,
	)

	return conn, channelID, nil
}

// ConnectViaRelay establishes a connection through the backend relay WebSocket.
// This is the Strategy 3 fallback: both agents connect outbound to the backend,
// which pipes bytes bidirectionally. No inbound port needed on the server agent.
//
// SECURITY: Direct session token sent via Authorization header.
// Uses the same binary frame protocol as direct TLS mode.
func ConnectViaRelay(relayURL, directToken string, cols, rows int) (net.Conn, uint32, error) {
	slog.Info("Relay connect: dialing backend relay", "relayUrl", relayURL)

	// Build WSS URL with role=local query param
	wsURL := strings.Replace(relayURL, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL += "?role=local"

	// SECURITY: Auth via Authorization header (not query param)
	header := nethttp.Header{}
	header.Set("Authorization", "Bearer "+directToken)

	dialer := wslib.Dialer{
		HandshakeTimeout: connectTimeout,
	}

	conn, _, err := dialer.Dial(wsURL, header)
	if err != nil {
		return nil, 0, fmt.Errorf("relay dial: %w", err)
	}

	// OPTIMIZATION: Enable TCP_NODELAY and increase buffers for low-latency relay
	if tcpConn, ok := conn.UnderlyingConn().(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
		_ = tcpConn.SetReadBuffer(256 * 1024)  // 256KB
		_ = tcpConn.SetWriteBuffer(256 * 1024) // 256KB
	}

	// Announce the browser's terminal size before anything else. The relay
	// buffers it until the server agent is paired; the server agent (4.31+)
	// opens the PTY at this size instead of 80x24, and older server agents
	// apply it as a normal resize right after the shell starts.
	sizePayload, _ := json.Marshal(map[string]int{"cols": cols, "rows": rows})
	if err := conn.WriteMessage(wslib.BinaryMessage, encodeFrame(TypeResize, 0, sizePayload)); err != nil {
		conn.Close()
		return nil, 0, fmt.Errorf("relay: send terminal size: %w", err)
	}

	// Wait for ACK from server agent (via relay)
	// Use longer timeout: server agent needs to receive DIRECT_OFFER, refresh token,
	// connect to relay, open PTY, and send ACK — all before we see it here.
	conn.SetReadDeadline(time.Now().Add(relayACKTimeout))
	_, message, err := conn.ReadMessage()
	if err != nil {
		conn.Close()
		return nil, 0, fmt.Errorf("relay: read ACK: %w", err)
	}

	if len(message) < frameHeaderSize {
		conn.Close()
		return nil, 0, fmt.Errorf("relay: ACK frame too short")
	}

	frameType := message[0]
	channelID := uint32(message[1])<<24 | uint32(message[2])<<16 | uint32(message[3])<<8 | uint32(message[4])

	if frameType == TypeError {
		payloadLen := int(message[5])<<24 | int(message[6])<<16 | int(message[7])<<8 | int(message[8])
		if payloadLen > 0 && len(message) >= frameHeaderSize+payloadLen {
			conn.Close()
			return nil, 0, fmt.Errorf("relay: server agent rejected: %s", string(message[frameHeaderSize:frameHeaderSize+payloadLen]))
		}
		conn.Close()
		return nil, 0, fmt.Errorf("relay: server agent rejected connection")
	}

	if frameType != TypeACK {
		conn.Close()
		return nil, 0, fmt.Errorf("relay: unexpected frame type 0x%02x (expected ACK)", frameType)
	}

	slog.Info("Relay connect: session established via relay",
		"channelId", channelID,
	)

	// Wrap the WebSocket connection in a net.Conn-compatible adapter
	rc := &relayConn{ws: conn, done: make(chan struct{})}
	_ = rc.extend("")
	conn.SetPongHandler(rc.extend)
	go rc.keepAlive()
	return rc, channelID, nil
}

// relayConn wraps a WebSocket connection to implement net.Conn for the Bridge.
// This allows the existing Bridge code to work with relay connections unchanged.
type relayConn struct {
	ws      *wslib.Conn
	done    chan struct{}
	closing sync.Once
	readBuf []byte // leftover bytes from previous WebSocket message
}

func (r *relayConn) Read(b []byte) (int, error) {
	// Drain leftover buffer first
	if len(r.readBuf) > 0 {
		n := copy(b, r.readBuf)
		r.readBuf = r.readBuf[n:]
		return n, nil
	}

	_ = r.extend("") // the browser may have held up the previous read
	_, message, err := r.ws.ReadMessage()
	if err != nil {
		return 0, err
	}

	// Return the raw binary frame as-is. The Bridge's read loop handles
	// frame parsing (header + payload extraction) itself. Previously this
	// method stripped the frame header and returned only the payload, which
	// caused the Bridge to misinterpret PTY output bytes as frame headers —
	// leading to corrupted reads and premature PTY exit.
	n := copy(b, message)
	if n < len(message) {
		r.readBuf = message[n:]
	}
	return n, nil
}

func (r *relayConn) Write(b []byte) (int, error) {
	// Send raw bytes as-is. The Bridge already encodes data into binary frames
	// (header + payload) before calling Write. If we wrapped them in another
	// frame here, the server agent would double-decode and get corrupted data.
	err := r.ws.WriteMessage(wslib.BinaryMessage, b)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (r *relayConn) Close() error {
	r.closing.Do(func() { close(r.done) })
	return r.ws.Close()
}

func (r *relayConn) LocalAddr() net.Addr                { return relayAddr{} }
func (r *relayConn) RemoteAddr() net.Addr               { return relayAddr{} }
func (r *relayConn) SetDeadline(t time.Time) error      { return nil }
func (r *relayConn) SetReadDeadline(t time.Time) error  { return r.ws.SetReadDeadline(t) }
func (r *relayConn) SetWriteDeadline(t time.Time) error { return r.ws.SetWriteDeadline(t) }

type relayAddr struct{}

func (relayAddr) Network() string { return "relay" }
func (relayAddr) String() string  { return "relay" }

// encodeFrame builds a binary frame: [type(1)] [channelID(4 BE)] [payloadLen(4 BE)] [payload]
// : always big-endian for multi-byte fields.
func encodeFrame(frameType byte, channelID uint32, payload []byte) []byte {
	buf := make([]byte, frameHeaderSize+len(payload))
	buf[0] = frameType
	buf[1] = byte(channelID >> 24)
	buf[2] = byte(channelID >> 16)
	buf[3] = byte(channelID >> 8)
	buf[4] = byte(channelID)
	pLen := uint32(len(payload))
	buf[5] = byte(pLen >> 24)
	buf[6] = byte(pLen >> 16)
	buf[7] = byte(pLen >> 8)
	buf[8] = byte(pLen)
	copy(buf[frameHeaderSize:], payload)
	return buf
}
