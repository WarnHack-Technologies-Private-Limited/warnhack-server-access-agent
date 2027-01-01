// Package direct implements the direct TLS listener for local agent connections.
// This allows local agents to connect directly to the server agent, bypassing
// the backend data plane for lower latency.
//
// SECURITY:
//   - TLS-only (no plaintext)
//   - Connections must be pre-announced via DIRECT_OFFER from gateway
//   - Direct session token validated against backend
//   - At most maxPendingHandshakes unauthenticated connections (DoS protection),
//     each for handshakeTimeout
//   - No idle timeout here; the spawner closes shells nobody types in for 2 hours
//   - Shares MaxChannels limit with gateway channels
package direct

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/fileops"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
)

const (
	handshakeTimeout     = 5 * time.Second
	maxPendingHandshakes = 20
	maxPendingPerAddress = 5
	scanReportInterval   = time.Hour
	// writeTimeout frees a session whose peer stopped reading. Dead peers are
	// otherwise found by TCP keepalive, which Go enables on accepted sockets.
	writeTimeout    = 2 * time.Minute
	maxFramePayload = 131072
	maxAcceptDelay  = time.Second
	reportInterval  = 60 * time.Second
)

// ChannelHandler defines callbacks for PTY channel lifecycle (same as tunnel package).
type ChannelHandler interface {
	OpenChannel(channelID uint32, cols, rows int, policy *pty.CommandPolicy) error
	WriteToChannel(channelID uint32, data []byte) error
	ResizeChannel(channelID uint32, cols, rows int) error
	CloseChannel(channelID uint32)
	ActiveCount() int
	// ChannelExited is closed once the channel's shell has ended.
	ChannelExited(channelID uint32) <-chan struct{}
	// RegisterChannelOutput sets a per-channel output override.
	// Direct-session channels use this to route PTY output over the TLS
	// connection instead of the gateway WebSocket tunnel.
	RegisterChannelOutput(channelID uint32, cb func(channelID uint32, data []byte))
	// UnregisterChannelOutput removes the per-channel output override.
	UnregisterChannelOutput(channelID uint32)
}

// PendingSession is a pre-announced direct session from the gateway.
type PendingSession struct {
	SessionID   string
	DirectToken string
	ExpiresAt   time.Time
	Policy      *pty.CommandPolicy // the user's blocked commands
}

// Listener accepts direct TLS connections from local agents.
type Listener struct {
	cfg      *config.Config
	handler  ChannelHandler
	listener net.Listener
	port     int
	certFP   string // SHA-256 fingerprint of our TLS cert

	pending   map[string]*PendingSession // sessionId → pending
	pendingMu sync.Mutex

	handshakeMu  sync.Mutex
	pendingTotal int
	pendingFrom  map[string]int // by address

	scanMu     sync.Mutex
	scanCount  int // since scanLogged
	scanLogged time.Time

	sessions   map[string]*directSession
	sessionsMu sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc
}

type directSession struct {
	sessionID        string
	conn             net.Conn
	bytesTransferred atomic.Int64
	startTime        time.Time
	cancel           context.CancelFunc
}

// NewListener creates a direct listener. Call Start() to begin accepting connections.
func NewListener(cfg *config.Config, handler ChannelHandler) *Listener {
	ctx, cancel := context.WithCancel(context.Background())
	return &Listener{
		cfg:      cfg,
		handler:  handler,
		pending:  make(map[string]*PendingSession),
		sessions: make(map[string]*directSession),
		ctx:      ctx,
		cancel:   cancel,
	}
}

// Start begins listening on the configured port with TLS.
// Returns the actual port (useful when configured as 0 for OS-assigned).
func (l *Listener) Start() (int, string, error) {
	tlsCfg, certFP, err := l.buildTLSConfig()
	if err != nil {
		return 0, "", fmt.Errorf("build TLS config: %w", err)
	}
	l.certFP = certFP

	addr := fmt.Sprintf(":%d", l.cfg.DirectListenerPort)
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return 0, "", fmt.Errorf("listen %s: %w", addr, err)
	}
	l.listener = ln
	l.port = ln.Addr().(*net.TCPAddr).Port

	slog.Info("Direct listener started",
		"port", l.port,
		"certFingerprint", certFP,
	)

	go l.acceptLoop()
	go l.cleanupPendingLoop()

	return l.port, certFP, nil
}

// Stop shuts down the listener and all active direct sessions.
func (l *Listener) Stop() {
	l.cancel()
	if l.listener != nil {
		l.listener.Close()
	}
	l.sessionsMu.Lock()
	for _, s := range l.sessions {
		s.conn.Close()
		s.cancel()
	}
	l.sessionsMu.Unlock()
}

// AddPendingSession registers a pre-announced session from the gateway.
func (l *Listener) AddPendingSession(sessionID, directToken string, ttlSec int, policy *pty.CommandPolicy) {
	l.pendingMu.Lock()
	defer l.pendingMu.Unlock()
	l.pending[sessionID] = &PendingSession{
		SessionID:   sessionID,
		DirectToken: directToken,
		ExpiresAt:   time.Now().Add(time.Duration(ttlSec) * time.Second),
		Policy:      policy,
	}
	slog.Info("Direct session offer registered", "sessionId", sessionID)
}

// Port returns the actual listening port.
func (l *Listener) Port() int { return l.port }

// CertFingerprint returns the SHA-256 fingerprint of the listener's TLS cert.
func (l *Listener) CertFingerprint() string { return l.certFP }

func (l *Listener) buildTLSConfig() (*tls.Config, string, error) {
	cert, err := tls.LoadX509KeyPair(l.cfg.ClientCertPath, l.cfg.ClientKeyPath)
	if err != nil {
		return nil, "", fmt.Errorf("load cert/key: %w", err)
	}

	// Compute SHA-256 fingerprint of our certificate
	if len(cert.Certificate) == 0 {
		return nil, "", fmt.Errorf("no certificate in chain")
	}
	digest := sha256.Sum256(cert.Certificate[0])
	certFP := hex.EncodeToString(digest[:])

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	// Load CA cert for optional client verification
	if l.cfg.CACertPath != "" {
		caCert, err := os.ReadFile(l.cfg.CACertPath)
		if err == nil {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(caCert)
			tlsCfg.ClientCAs = pool
			// Don't require client certs — local agents may not have mTLS
			tlsCfg.ClientAuth = tls.NoClientCert
		}
	}

	return tlsCfg, certFP, nil
}

func (l *Listener) acceptLoop() {
	var delay time.Duration
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			select {
			case <-l.ctx.Done():
				return
			default:
				// Out of file descriptors, for one, persists: do not spin on it.
				delay = min(max(delay*2, 5*time.Millisecond), maxAcceptDelay)
				slog.Error("Direct listener accept error", "error", err, "retryIn", delay)
				time.Sleep(delay)
				continue
			}
		}
		delay = 0

		// DoS protection: limit pending handshakes
		release, ok := l.takeHandshakeSlot(conn.RemoteAddr())
		if !ok {
			l.logScanReject("too many at once", nil)
			conn.Close()
			continue
		}

		go func() {
			// Held only until the session is authenticated: an open terminal
			// is not a pending handshake.
			defer release()
			l.handleConnection(conn, release)
		}()
	}
}

func (l *Listener) handleConnection(conn net.Conn, handshakeDone func()) {
	// Handshake timeout
	conn.SetDeadline(time.Now().Add(handshakeTimeout))

	// PERFORMANCE: Disable Nagle's algorithm for low-latency terminal data
	if tlsConn, ok := conn.(*tls.Conn); ok {
		if tcpConn, ok := tlsConn.NetConn().(*net.TCPConn); ok {
			tcpConn.SetNoDelay(true)
		}
	}

	// Step 1: Read full DIRECT_AUTH frame (header + payload)
	header := make([]byte, protocol.HeaderSize)
	if _, err := io.ReadFull(conn, header); err != nil {
		l.logScanReject("failed to read header", err)
		conn.Close()
		return
	}

	if header[0] != protocol.TypeDirectAuth {
		l.logScanReject(fmt.Sprintf("expected DIRECT_AUTH frame, got 0x%02x", header[0]), nil)
		conn.Close()
		return
	}

	// Parse payload length from header (big-endian)
	payloadLen := int(binary.BigEndian.Uint32(header[5:9]))
	if payloadLen <= 0 || payloadLen > 8192 {
		slog.Warn("Direct handshake: invalid payload length", "len", payloadLen)
		conn.Close()
		return
	}

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		slog.Warn("Direct handshake: failed to read payload", "error", err)
		conn.Close()
		return
	}

	// Parse auth payload
	var authReq struct {
		SessionID   string `json:"sessionId"`
		DirectToken string `json:"directToken"`
		Cols        int    `json:"cols"`
		Rows        int    `json:"rows"`
	}
	authReq.Cols = 80
	authReq.Rows = 24
	if err := json.Unmarshal(payload, &authReq); err != nil {
		slog.Warn("Direct handshake: invalid auth payload", "error", err)
		l.sendErrorAndClose(conn, 0, "Invalid auth payload")
		return
	}

	// Step 2: Check pre-announcement (SECURITY: fail closed)
	l.pendingMu.Lock()
	pending, exists := l.pending[authReq.SessionID]
	if exists {
		delete(l.pending, authReq.SessionID)
	}
	l.pendingMu.Unlock()

	if !exists {
		slog.Warn("Direct handshake: session not pre-announced", "sessionId", authReq.SessionID)
		l.sendErrorAndClose(conn, 0, "Session not pre-announced")
		return
	}

	if time.Now().After(pending.ExpiresAt) {
		slog.Warn("Direct handshake: pending session expired", "sessionId", authReq.SessionID)
		l.sendErrorAndClose(conn, 0, "Session offer expired")
		return
	}

	// Step 3: Validate token against backend
	if err := l.validateTokenWithBackend(authReq.SessionID, authReq.DirectToken); err != nil {
		slog.Warn("Direct handshake: backend validation failed",
			"sessionId", authReq.SessionID,
			"error", err,
		)
		l.sendErrorAndClose(conn, 0, "Token validation failed")
		return
	}

	handshakeDone()

	// Step 4: Check channel capacity (shared with gateway)
	if l.handler.ActiveCount() >= l.cfg.MaxChannels {
		slog.Warn("Direct handshake: max channels reached", "sessionId", authReq.SessionID)
		l.sendErrorAndClose(conn, 0, "Max channels reached")
		return
	}

	// Step 5: Open PTY channel
	channelID := l.allocateChannelID()
	// Associate the channel with the backend sessionId for command-audit
	// attribution.
	type sessionTracker interface {
		SetChannelSession(channelID uint32, sessionID string)
	}
	if st, ok := l.handler.(sessionTracker); ok {
		st.SetChannelSession(channelID, authReq.SessionID)
	}
	if err := l.handler.OpenChannel(channelID, authReq.Cols, authReq.Rows, pending.Policy); err != nil {
		slog.Error("Direct: failed to open PTY", "sessionId", authReq.SessionID, "error", err)
		l.sendErrorAndClose(conn, channelID, "Failed to open PTY")
		return
	}

	// Clear deadline for data phase
	conn.SetDeadline(time.Time{})

	// Send ACK
	ack := protocol.Encode(&protocol.Frame{
		Type:      protocol.TypeACK,
		ChannelID: channelID,
		Payload:   []byte(`{"status":"connected","mode":"direct"}`),
	})
	if _, err := conn.Write(ack); err != nil {
		slog.Error("Direct: failed to send ACK", "error", err)
		l.handler.CloseChannel(channelID)
		conn.Close()
		return
	}

	slog.Info("Direct session established",
		"sessionId", authReq.SessionID,
		"channelId", channelID,
	)

	// Track session
	sessCtx, sessCancel := context.WithCancel(l.ctx)
	ds := &directSession{
		sessionID: authReq.SessionID,
		conn:      conn,
		startTime: time.Now(),
		cancel:    sessCancel,
	}
	l.sessionsMu.Lock()
	l.sessions[authReq.SessionID] = ds
	l.sessionsMu.Unlock()

	// Start session reporter
	go l.reportLoop(sessCtx, ds)

	// Bridge: conn ↔ PTY via binary frame protocol
	l.bridgeSession(sessCtx, ds, conn, channelID)

	// Cleanup
	l.handler.CloseChannel(channelID)
	sessCancel()
	conn.Close()

	l.sessionsMu.Lock()
	delete(l.sessions, authReq.SessionID)
	l.sessionsMu.Unlock()

	// Final report
	l.sendReport(ds, "closed")

	slog.Info("Direct session ended",
		"sessionId", authReq.SessionID,
		"duration", time.Since(ds.startTime).Round(time.Second),
		"bytes", ds.bytesTransferred.Load(),
	)
}

func (l *Listener) bridgeSession(ctx context.Context, ds *directSession, conn net.Conn, channelID uint32) {
	done := make(chan struct{})

	// Write mutex for the TLS connection — both the outbound relay (PTY→TLS)
	// and inbound error responses may write concurrently.
	var writeMu sync.Mutex
	write := func(data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, err := conn.Write(data)
		if err != nil {
			conn.Close() // a partial TLS record cannot be resumed
		}
		return err
	}

	// File handler for direct sessions: sends responses back through the TLS connection
	directFileHandler := fileops.NewHandler(func(_ uint32, data []byte) error { return write(data) }).RunAs(l.cfg.RunAsUser)
	defer directFileHandler.Cleanup()

	// Register per-channel output override: PTY output → direct TLS connection
	// instead of the default gateway WebSocket tunnel.
	l.handler.RegisterChannelOutput(channelID, func(_ uint32, data []byte) {
		// Encode as DATA frame: [type(1)] [channelID(4 BE)] [payloadLen(4 BE)] [payload]
		//: always big-endian for multi-byte fields.
		frame := protocol.Encode(&protocol.Frame{
			Type:      protocol.TypeData,
			ChannelID: channelID,
			Payload:   data,
		})
		if err := write(frame); err != nil {
			slog.Debug("Direct session: write to TLS failed", "sessionId", ds.sessionID, "error", err)
		}
		ds.bytesTransferred.Add(int64(len(data)))
	})
	defer l.handler.UnregisterChannelOutput(channelID)

	// Read from connection → write to PTY (inbound: local agent → server agent)
	go func() {
		defer func() {
			select {
			case <-done:
			default:
				close(done)
			}
		}()

		header := make([]byte, protocol.HeaderSize)
		for {
			// No read deadline: watching output (tail -f, a build) sends nothing
			// inbound, and a 5-minute deadline here ended those sessions. The
			// spawner closes shells idle for 2 hours.
			if _, err := io.ReadFull(conn, header); err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Debug("Direct session read ended", "sessionId", ds.sessionID, "error", err)
				return
			}

			frameType := header[0]
			payloadLen := int(binary.BigEndian.Uint32(header[5:9]))

			if payloadLen > maxFramePayload {
				slog.Warn("Direct session: oversized frame", "sessionId", ds.sessionID, "len", payloadLen)
				return
			}
			if payloadLen > 0 {
				payload := make([]byte, payloadLen)
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}

				switch frameType {
				case protocol.TypeData:
					// Intercept frontend latency measurement PING messages
					// Frontend sends \x00PING\x00 every 5s for latency tracking
					// Respond with \x00PONG\x00 without forwarding to PTY
					if payloadLen == 6 && payload[0] == 0x00 && payload[5] == 0x00 &&
						string(payload[1:5]) == "PING" {
						pongMsg := []byte{0x00, 'P', 'O', 'N', 'G', 0x00}
						pongFrame := protocol.Encode(&protocol.Frame{
							Type:      protocol.TypeData,
							ChannelID: channelID,
							Payload:   pongMsg,
						})
						if err := write(pongFrame); err != nil {
							slog.Debug("Direct: failed to send PONG", "error", err)
						}
						continue
					}

					ds.bytesTransferred.Add(int64(payloadLen))
					if err := l.handler.WriteToChannel(channelID, payload); err != nil && !errors.Is(err, pty.ErrInputFull) {
						slog.Error("Direct: write to PTY failed", "error", err)
						return
					}
				case protocol.TypeResize:
					var size struct {
						Cols int `json:"cols"`
						Rows int `json:"rows"`
					}
					if err := json.Unmarshal(payload, &size); err == nil {
						l.handler.ResizeChannel(channelID, size.Cols, size.Rows)
					}
				case protocol.TypeCloseChannel:
					return
				case protocol.TypeFileList, protocol.TypeFileDownload, protocol.TypeFileUpload, protocol.TypeFileOp:
					directFileHandler.Dispatch(frameType, channelID, payload)
				}
			} else if frameType == protocol.TypeCloseChannel {
				return
			}
		}
	}()

	select {
	case <-done:
	case <-ctx.Done():
	case <-l.handler.ChannelExited(channelID):
		// End the session with its shell, or `exit` leaves a dead terminal open.
		_ = write(protocol.Encode(&protocol.Frame{Type: protocol.TypeCloseChannel, ChannelID: channelID}))
	}
}

// logScanReject counts connections that are not from WarnHack, and writes a line
// an hour about them. An open port gets hundreds a day, and one line for each
// minute with one in it was two thirds of the whole log.
func (l *Listener) logScanReject(reason string, err error) {
	l.scanMu.Lock()
	defer l.scanMu.Unlock()
	l.scanCount++
	if time.Since(l.scanLogged) < scanReportInterval {
		return
	}
	slog.Info("Turned away on the direct port, most likely scanners",
		"connections", l.scanCount, "latestReason", reason, "latestError", err)
	l.scanCount, l.scanLogged = 0, time.Now()
}

// takeHandshakeSlot reserves a place for a connection that has not shown who it
// is. One address gets only a few of them, or a single scanner keeps out the
// people the port is for.
func (l *Listener) takeHandshakeSlot(addr net.Addr) (release func(), ok bool) {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	l.handshakeMu.Lock()
	defer l.handshakeMu.Unlock()
	if l.pendingTotal >= maxPendingHandshakes || l.pendingFrom[host] >= maxPendingPerAddress {
		return nil, false
	}
	if l.pendingFrom == nil {
		l.pendingFrom = map[string]int{}
	}
	l.pendingTotal++
	l.pendingFrom[host]++
	return sync.OnceFunc(func() {
		l.handshakeMu.Lock()
		defer l.handshakeMu.Unlock()
		l.pendingTotal--
		if l.pendingFrom[host]--; l.pendingFrom[host] == 0 {
			delete(l.pendingFrom, host)
		}
	}), true
}

func (l *Listener) sendErrorAndClose(conn net.Conn, channelID uint32, msg string) {
	errFrame := protocol.Encode(&protocol.Frame{
		Type:      protocol.TypeError,
		ChannelID: channelID,
		Payload:   []byte(msg),
	})
	conn.Write(errFrame)
	conn.Close()
}

var channelCounter atomic.Uint32

func init() {
	// Start direct channel IDs at 10000 to avoid collision with gateway channels
	channelCounter.Store(10000)
}

func (l *Listener) allocateChannelID() uint32 {
	return channelCounter.Add(1)
}

func (l *Listener) validateTokenWithBackend(sessionID, token string) error {
	url := fmt.Sprintf("%s/api/session/direct/%s/validate", l.cfg.GatewayURL, sessionID)

	body, _ := json.Marshal(map[string]string{
		"directToken": token,
	})

	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	// SECURITY: Token in Authorization header, never URL
	req.Header.Set("Authorization", "Bearer "+l.cfg.AgentToken)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("backend request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("backend returned %d", resp.StatusCode)
	}

	var result struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if !result.Success {
		return fmt.Errorf("backend rejected token")
	}

	return nil
}

func (l *Listener) cleanupPendingLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-l.ctx.Done():
			return
		case <-ticker.C:
			l.pendingMu.Lock()
			now := time.Now()
			for id, p := range l.pending {
				if now.After(p.ExpiresAt) {
					delete(l.pending, id)
					slog.Debug("Expired pending direct session", "sessionId", id)
				}
			}
			l.pendingMu.Unlock()
		}
	}
}

func (l *Listener) reportLoop(ctx context.Context, ds *directSession) {
	ticker := time.NewTicker(reportInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.sendReport(ds, "active")
		}
	}
}

func (l *Listener) sendReport(ds *directSession, status string) {
	url := fmt.Sprintf("%s/api/session/direct/%s/report", l.cfg.GatewayURL, ds.sessionID)

	body, _ := json.Marshal(map[string]interface{}{
		"bytesTransferred": ds.bytesTransferred.Load(),
		"duration":         int(time.Since(ds.startTime).Seconds()),
		"status":           status,
		"reporter":         "server-agent",
	})

	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		slog.Warn("Direct report: create request failed", "error", err)
		return
	}

	// SECURITY: Token in Authorization header
	req.Header.Set("Authorization", "Bearer "+l.cfg.AgentToken)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		slog.Warn("Direct report: request failed", "sessionId", ds.sessionID, "error", err)
		return
	}
	resp.Body.Close()
}
