// Package tunnel manages the WebSocket connection to the WarnHack gateway
// and routes binary frames to/from PTY channels.
//
// HARDENED:
//   - mTLS: Agent presents client certificate, verifies gateway cert
//   - Authorization header: Token sent via header (not query param)
//   - Command signing: All inbound commands verified before execution
//   - Agent-side authorization: Validates user context before PTY spawn
package tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/auth"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/fileops"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/security"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/updater"
	"github.com/gorilla/websocket"
)

// ChannelHandler defines callbacks for PTY channel lifecycle.
type ChannelHandler interface {
	OpenChannel(channelID uint32, cols, rows int, policy *pty.CommandPolicy) error
	WriteToChannel(channelID uint32, data []byte) error
	ResizeChannel(channelID uint32, cols, rows int) error
	CloseChannel(channelID uint32)
}

// MetricsProvider returns the latest metrics JSON payload.
type MetricsProvider func() []byte

// DirectOfferHandler is called when a DIRECT_OFFER frame arrives from the gateway.
type DirectOfferHandler func(sessionID, directToken string, connectTimeoutMs int, policy *pty.CommandPolicy)

// DirectControlHandler is called when a DIRECT_CONTROL frame arrives from the gateway.
// It tells the agent to dynamically start or stop the direct TLS listener.
type DirectControlHandler func(enabled bool, port int)

// Transport-level keepalive timings for the gateway WebSocket.
//
// These detect half-open / silently-dropped connections (NAT mapping
// timeouts, proxy/CDN idle reapers such as Cloudflare's ~100s limit) that an
// application-level heartbeat frame CANNOT detect: proxies only count
// WebSocket protocol-level control frames as activity, and a blocked
// ReadMessage() never returns on a half-open socket — leaving the agent in a
// "connected" zombie state that never reconnects while the gateway already
// considers it offline.
//
//   - pingPeriod: how often we send a WS PING control frame. MUST stay well
//     below common proxy idle timeouts (nginx 60s, Cloudflare 100s).
//   - pongWait:   read deadline. If no PONG (or any frame) arrives within this
//     window, ReadMessage() fails and the reconnect loop kicks in.
//   - writeWait:  max time to flush a control frame.
const (
	pongWait   = 60 * time.Second
	pingPeriod = 20 * time.Second
	// stableAfter is how long a connection has to last before a freshly
	// installed agent version is considered good.
	stableAfter = time.Minute
	writeWait   = 10 * time.Second
	// dataWriteWait bounds one data frame. Without it a stalled gateway held
	// the write lock, and with it every terminal, until TCP gave up.
	dataWriteWait = 30 * time.Second
)

// Credentials the gateway keeps rejecting do not start working by themselves:
// after this many failures in a row, retry rarely instead of every minute.
const (
	authFailuresBeforeSlowRetry = 10
	authSlowRetry               = 15 * time.Minute
)

// errAuthRejected marks a dial the gateway refused with 401 or 403. Other
// refusals, such as a proxy's 502 while the backend restarts, are not about
// credentials.
var errAuthRejected = errors.New("gateway rejected the agent credentials")

// ErrNotConnected means the tunnel is down at the moment.
var ErrNotConnected = errors.New("not connected")

// Connector maintains the persistent WebSocket tunnel to the gateway.
var framePool = sync.Pool{New: func() interface{} { return make([]byte, 0, 40960) }}

type Connector struct {
	cfg        *config.Config
	handler    ChannelHandler
	metrics    MetricsProvider
	conn       *websocket.Conn
	mu         sync.Mutex
	cancel     context.CancelFunc
	verifier   *security.CommandVerifier
	authorizer *security.AgentAuthorizer

	// Direct connectivity
	directOfferHandler   DirectOfferHandler
	directControlHandler DirectControlHandler
	directListenerPort   int
	directCertFP         string

	// File transfer
	fileHandler *fileops.Handler

	updateHost updater.Host

	// Set for an update: Run does not connect any more. serving is held while
	// there is a connection.
	holding atomic.Bool
	serving sync.Mutex

	// The current time without the gateway. Only Run's goroutine uses it.
	outage outage
	// When the connection loop has to show up again, see watchdog.go.
	due atomic.Pointer[time.Time]

	// Concurrency slots for non-interactive exec (MCP / AI assistant).
	execSlots chan struct{}
}

const (
	// maxConcurrentExecs bounds simultaneous non-interactive commands so a
	// runaway client can't fork-bomb the host through the exec channel.
	maxConcurrentExecs = 8
	// maxExecTimeout is the longest a single exec may run; longer work
	// belongs in a background job.
	maxExecTimeout = 5 * time.Minute
)

// NewConnector creates a new tunnel connector with security features.
func NewConnector(cfg *config.Config, handler ChannelHandler, metrics MetricsProvider) *Connector {
	c := &Connector{
		cfg:       cfg,
		handler:   handler,
		metrics:   metrics,
		execSlots: make(chan struct{}, maxConcurrentExecs),
	}

	// Initialize command verifier if signing key is available
	if cfg.HasCommandSigning() {
		v, err := security.NewCommandVerifier(cfg.CommandSigningKey)
		if err != nil {
			// Not a reason to obey anybody. Without a verifier commands need no signature.
			slog.Error("The command signing key is not readable: commands are refused until the agent is installed again", "error", err)
			c.verifier = security.RefuseAll()
		} else {
			c.verifier = v
			slog.Info("Command signature verification enabled")
		}
	} else {
		slog.Warn("Command signing key not configured -- commands will NOT be verified")
	}

	// Initialize agent-side authorizer
	c.authorizer = security.NewAgentAuthorizer(cfg.AgentID, cfg.OrgID, cfg.ServerID)
	slog.Info("Agent-side authorization enabled",
		"agentId", cfg.AgentID,
		"orgId", cfg.OrgID,
		"serverId", cfg.ServerID,
	)

	// Initialize file transfer handler
	c.fileHandler = fileops.NewHandler(func(_ uint32, data []byte) error {
		return c.write(data)
	}).RunAs(cfg.RunAsUser)

	return c
}

// SetUpdateHost tells UPDATE_NOW how to reach the open terminals.
func (c *Connector) SetUpdateHost(h updater.Host) { c.updateHost = h }

// Busy reports whether a command or file transfer is running for the gateway.
func (c *Connector) Busy() bool { return len(c.execSlots) > 0 || c.fileHandler.Busy() }

// Hold gives up the connection and stays without one, because another version of
// this program goes on in a moment. It returns once unfinished transfers are cleaned up.
func (c *Connector) Hold() {
	c.holding.Store(true)
	c.mu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.mu.Unlock()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if c.serving.TryLock() {
			c.serving.Unlock()
			return
		}
	}
	slog.Warn("The connection does not end, going on without it")
}

// Channels and TakeChannels carry over who may do what on the open channels.
func (c *Connector) Channels() (json.RawMessage, error) { return c.authorizer.Export() }

func (c *Connector) TakeChannels(raw json.RawMessage, exists func(channelID uint32) bool) error {
	return c.authorizer.Import(raw, exists)
}

// SetDirectOfferHandler sets the callback for DIRECT_OFFER frames from the gateway.
func (c *Connector) SetDirectOfferHandler(h DirectOfferHandler) {
	c.directOfferHandler = h
}

// SetDirectControlHandler sets the callback for DIRECT_CONTROL frames from the gateway.
func (c *Connector) SetDirectControlHandler(h DirectControlHandler) {
	c.directControlHandler = h
}

// SetDirectListenerInfo stores the direct listener address for DIRECT_READY frames.
func (c *Connector) SetDirectListenerInfo(port int, certFP string) {
	c.directListenerPort = port
	c.directCertFP = certFP
}

// Run connects to the gateway and processes frames.
// Reconnects with exponential backoff on failure.
// Resets backoff after a sustained connection (>30s).
// Auto-re-registers after repeated auth failures (5 consecutive 401s).
func (c *Connector) Run(ctx context.Context) error {
	attempt := 0
	consecutiveAuthFailures := 0
	c.aliveFor(time.Minute)
	go c.watch(ctx, 30*time.Second, stuckAfter)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if c.holding.Load() {
			c.aliveFor(time.Hour)
			<-ctx.Done()
			return ctx.Err()
		}

		connStart := time.Now()
		c.aliveFor(time.Minute)
		c.serving.Lock()
		err := c.connectAndServe(ctx)
		c.serving.Unlock()
		c.aliveFor(time.Minute)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.outage.add(err)

		// The tunnel is down: every open shell is now orphaned until the
		// gateway resumes it (RESUME_CHANNEL) after we reconnect.
		if dt, ok := c.handler.(interface{ MarkAllDetached() }); ok {
			dt.MarkAllDetached()
		}

		// If we stayed connected for >30s, it was a real session — reset everything
		if time.Since(connStart) > 30*time.Second {
			attempt = 0
			consecutiveAuthFailures = 0
		}

		attempt++

		delay := backoff(attempt)

		if errors.Is(err, errAuthRejected) {
			consecutiveAuthFailures++

			// Fast path: try token refresh immediately
			if c.maybeRefreshToken() {
				slog.Info("Token refreshed after auth rejection, retrying connection immediately")
				consecutiveAuthFailures = 0
				attempt = 0
				delay = 500 * time.Millisecond
			} else if consecutiveAuthFailures >= 2 {
				// Fast refresh failed (or token unrecoverable) — trigger cert-based auto-re-registration
				// on 2nd failure rather than waiting for 5 exponential backoff cycles (saves ~5 mins)
				slog.Warn("Auth failed and token refresh unsuccessful — attempting auto-re-registration",
					"consecutiveAuthFailures", consecutiveAuthFailures,
				)
				if reregErr := c.autoReRegister(); reregErr != nil {
					slog.Error("Auto-re-registration failed", "error", reregErr)
				} else {
					slog.Info("Auto-re-registration successful, resetting connection state")
					attempt = 0
					consecutiveAuthFailures = 0
					delay = 500 * time.Millisecond
				}
			}
			if consecutiveAuthFailures >= authFailuresBeforeSlowRetry {
				delay = authSlowRetry + time.Duration(rand.Int63n(int64(authSlowRetry/4)))
				slog.Error("The gateway keeps rejecting this agent's credentials. Re-install it with a new install command from the dashboard",
					"consecutiveAuthFailures", consecutiveAuthFailures)
			}
		} else {
			consecutiveAuthFailures = 0
		}

		slog.Warn("Connection lost, reconnecting",
			"error", err,
			"attempt", attempt,
			"consecutiveAuthFailures", consecutiveAuthFailures,
			"retryIn", delay,
		)

		c.aliveFor(delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

func (c *Connector) connectAndServe(ctx context.Context) error {
	wsURL := buildWSURL(c.cfg)
	slog.Info("Connecting to gateway", "url", wsURL)

	// SECURITY: Send token via Authorization header (not query param)
	header := http.Header{}
	header.Set("Authorization", "Bearer "+c.cfg.AgentToken)
	header.Set("X-Agent-ID", c.cfg.AgentID)
	header.Set("X-Agent-Version", strings.TrimPrefix(updater.Version, "v"))
	// Tells the gateway to refuse recovery without a signature from now on.
	header.Set("X-Agent-Key-Proof", "1")
	if c.outage.active() {
		header.Set("X-Agent-Last-Outage", c.outage.header())
	}

	dialer := websocket.Dialer{
		HandshakeTimeout:  10 * time.Second,
		EnableCompression: false, // No compression for terminal data (adds latency)
	}

	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		return err
	}
	dialer.TLSClientConfig = tlsCfg

	conn, resp, err := dialer.DialContext(ctx, wsURL, header)
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return fmt.Errorf("websocket dial: %w: %w", &refusedDial{resp.StatusCode}, errAuthRejected)
		}
		if resp != nil {
			// "bad handshake" is all the library says, also about a proxy's 502.
			return fmt.Errorf("websocket dial: %w", &refusedDial{resp.StatusCode})
		}
		return fmt.Errorf("websocket dial: %w", err)
	}

	// PERFORMANCE + RELIABILITY: Disable Nagle for low-latency keystrokes,
	// grow TCP buffers, and enable OS-level TCP keepalive as a backstop for
	// half-open detection. NOTE: on the mTLS path UnderlyingConn() is a
	// *tls.Conn, so a naive *net.TCPConn assertion silently fails — the helper
	// unwraps the TLS connection to reach the real socket.
	configureTCPConn(conn)

	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()

	defer func() {
		conn.Close()
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
		// The gateway forgets its file channels with the connection.
		c.fileHandler.Cleanup()
	}()

	if o := c.outage; o.active() {
		slog.Info("Connected to gateway", "agentId", c.cfg.AgentID,
			"offlineFor", time.Since(o.since).Round(100*time.Millisecond), "cause", o.cause, "failedTries", o.tries, "lastFailure", o.last)
	} else {
		slog.Info("Connected to gateway", "agentId", c.cfg.AgentID)
	}
	c.outage = outage{}

	ctx2, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	defer cancel()

	// Send DIRECT_READY if direct listener is active. Off this
	// goroutine: finding the external IP can take 5s, during which no terminal
	// could resume.
	if port, certFP := c.directListenerPort, c.directCertFP; port > 0 {
		go c.sendDirectReady(port, certFP)
	}

	stable := time.AfterFunc(stableAfter, updater.ConfirmTrial)
	defer stable.Stop()

	// TRANSPORT KEEPALIVE: arm the read deadline and refresh it whenever the
	// gateway answers our PING with a PONG. If the link goes half-open (proxy
	// reap, NAT timeout, gateway gone), no PONG arrives, ReadMessage() below
	// returns an i/o timeout, and the Run() loop reconnects with backoff.
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	c.aliveFor(pongWait)
	conn.SetPongHandler(func(string) error {
		c.aliveFor(pongWait)
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})

	go c.heartbeatLoop(ctx2, conn)
	go c.metricsLoop(ctx2)
	go c.proactiveTokenRotation(ctx2)

	// Close connection when context is cancelled to unblock ReadMessage
	go func() {
		<-ctx2.Done()
		conn.Close()
	}()

	// Read loop
	for {
		select {
		case <-ctx2.Done():
			return ctx2.Err()
		default:
		}

		_, message, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		// Any inbound frame proves the link is alive — extend the deadline.
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		c.aliveFor(pongWait)

		// PERF: Fast path for DATA frames — they are NOT signed, so skip
		// the expensive ParseSignedFrame() attempt entirely.
		// DATA frames start with byte 0x02 (TypeData).
		if len(message) >= protocol.HeaderSize && message[0] == protocol.TypeData {
			frame, decErr := protocol.Decode(message)
			if decErr != nil {
				slog.Error("Invalid data frame", "error", decErr)
				continue
			}
			c.handleFrame(frame)
			continue
		}

		// SECURITY: Try to parse as signed frame first (for OPEN_CHANNEL, etc.)
		signed := false
		if c.verifier != nil {
			envelope, innerFrame, parseErr := security.ParseSignedFrame(message)
			if parseErr == nil && envelope != nil {
				// Verify signature
				if err := c.verifier.VerifyFrame(envelope, innerFrame); err != nil {
					slog.Error("Command signature verification FAILED -- rejecting",
						"error", err,
					)
					continue // DROP the frame
				}
				slog.Debug("Command signature verified")
				message = innerFrame
				signed = true
			}
			// If parse fails, treat as unsigned; mustBeSigned decides below.
		}

		frame, err := protocol.Decode(message)
		if err != nil {
			slog.Error("Invalid frame", "error", err)
			continue
		}

		if c.verifier != nil && !signed && c.mustBeSigned(frame) {
			slog.Error("Unsigned command -- rejecting", "type", fmt.Sprintf("0x%02x", frame.Type), "channelId", frame.ChannelID)
			continue
		}

		c.handleFrame(frame)
	}
}

// mustBeSigned reports whether a frame may only be obeyed with a valid
// signature. SECURITY: without this, leaving the signature off was enough to
// get around it.
func (c *Connector) mustBeSigned(f *protocol.Frame) bool {
	switch f.Type {
	case protocol.TypeData, protocol.TypeResize, protocol.TypeCloseChannel, protocol.TypeHeartbeat:
		return false
	case protocol.TypeExec, protocol.TypeResumeChannel,
		protocol.TypeFileList, protocol.TypeFileDownload, protocol.TypeFileUpload, protocol.TypeFileOp:
		// Gateways before 4.34 send these unsigned.
		auth := c.authorizer.GetChannelAuth(f.ChannelID)
		return auth != nil && auth.SignedFrames
	default:
		return true
	}
}

// buildTLSConfig decides which gateway the agent talks to.
//
// The gateway's certificate must be signed by a CA of the system, or by WarnHack's
// own, which the agent got at registration, and must match the pinned fingerprint
// if one is set. The agent also presents its own certificate. That one may be
// missing; the pin applies all the same.
func (c *Connector) buildTLSConfig() (*tls.Config, error) {
	systemPool, err := x509.SystemCertPool()
	if err != nil {
		slog.Warn("Could not load system cert pool, creating empty pool", "error", err)
		systemPool = x509.NewCertPool()
	}
	// For development and self-hosted setups.
	if caCert, err := os.ReadFile(c.cfg.CACertPath); err == nil {
		systemPool.AppendCertsFromPEM(caCert)
	}
	tlsCfg := &tls.Config{RootCAs: systemPool, MinVersion: tls.VersionTLS12}

	if c.cfg.HasMTLS() {
		cert, err := tls.LoadX509KeyPair(c.cfg.ClientCertPath, c.cfg.ClientKeyPath)
		if err != nil {
			slog.Warn("Connecting without the agent's own certificate", "error", err)
		} else {
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}

	if c.cfg.GatewayCertFingerprint == "" {
		return tlsCfg, nil
	}
	want, err := hex.DecodeString(strings.ReplaceAll(c.cfg.GatewayCertFingerprint, ":", ""))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("GATEWAY_CERT_FINGERPRINT is not a SHA-256 fingerprint, so the agent does not connect")
	}
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("certificate pinning: no certificates presented by gateway")
		}
		// Pin against the leaf (server) certificate
		if got := sha256.Sum256(rawCerts[0]); !bytes.Equal(got[:], want) {
			slog.Error("The gateway shows another certificate than the pinned one", "expected", hex.EncodeToString(want), "actual", hex.EncodeToString(got[:]))
			return fmt.Errorf("certificate pinning: fingerprint mismatch (possible MITM)")
		}
		return nil
	}
	return tlsCfg, nil
}

// isLocalChannel reports whether a channel belongs to a Local terminal, whose
// data travels over the direct connection or the relay.
func (c *Connector) isLocalChannel(channelID uint32) bool {
	h, ok := c.handler.(interface{ IsLocalChannel(channelID uint32) bool })
	return ok && h.IsLocalChannel(channelID)
}

func (c *Connector) handleFrame(f *protocol.Frame) {
	// SECURITY: this connection has no business with Local terminals. Without the
	// check it could type into one, and fetch what it last showed.
	if c.isLocalChannel(f.ChannelID) {
		slog.Warn("Ignoring a frame for a Local terminal on the gateway connection",
			"type", protocol.TypeName(f.Type), "channelId", f.ChannelID)
		return
	}

	switch f.Type {
	case protocol.TypeOpenChannel:
		// Parse the enhanced payload with user context
		var req struct {
			Cols          int                `json:"cols"`
			Rows          int                `json:"rows"`
			UserID        string             `json:"userId"`
			ServerID      string             `json:"serverId"`
			OrgID         string             `json:"orgId"`
			Permission    string             `json:"permission"`
			ChannelType   string             `json:"channelType"` // "pty" (default) or "files"
			CommandPolicy *pty.CommandPolicy `json:"commandPolicy"`
			SignedFrames  bool               `json:"signedFrames"`
		}
		req.Cols = 80
		req.Rows = 24
		if len(f.Payload) > 0 {
			_ = json.Unmarshal(f.Payload, &req)
		}

		// SECURITY: Agent-side authorization check
		authCtx := &security.ChannelAuthContext{
			UserID:     req.UserID,
			ServerID:   req.ServerID,
			OrgID:      req.OrgID,
			Permission: req.Permission,

			SignedFrames: req.SignedFrames,
		}

		if err := c.authorizer.ValidateOpenChannel(f.ChannelID, authCtx); err != nil {
			slog.Error("Agent-side authorization DENIED",
				"channelId", f.ChannelID,
				"error", err,
				"userId", req.UserID,
			)
			c.sendErrorFrame(f.ChannelID, fmt.Sprintf("Authorization denied: %s", err))
			return
		}

		// File/exec-only channel: the authorizer has stored the channel context (so
		// per-channel file-op authorization below works), but no PTY is spawned.
		// This is the standalone file manager and MCP run_command path.
		if req.ChannelType == "files" || req.ChannelType == "exec" {
			slog.Info("Opening headless channel", "type", req.ChannelType, "channelId", f.ChannelID, "userId", req.UserID)
			c.sendACK(f.ChannelID)
			return
		}

		slog.Info("Opening channel",
			"channelId", f.ChannelID,
			"cols", req.Cols,
			"rows", req.Rows,
			"userId", req.UserID,
		)

		// Set per-user tracking before opening the channel (for per-user limits)
		type userTracker interface {
			SetChannelUser(channelID uint32, userID string)
		}
		if ut, ok := c.handler.(userTracker); ok && req.UserID != "" {
			ut.SetChannelUser(f.ChannelID, req.UserID)
		}

		if err := c.handler.OpenChannel(f.ChannelID, req.Cols, req.Rows, req.CommandPolicy); err != nil {
			slog.Error("Failed to open channel", "channelId", f.ChannelID, "error", err)
			c.sendErrorFrame(f.ChannelID, err.Error())
			c.authorizer.RemoveChannel(f.ChannelID)
			return
		}

		c.sendACK(f.ChannelID)

	case protocol.TypeData:
		// Intercept frontend latency measurement PING messages
		// Frontend sends \x00PING\x00 every 5s for latency tracking
		// Respond with \x00PONG\x00 without forwarding to PTY
		if len(f.Payload) == 6 && f.Payload[0] == 0x00 && f.Payload[5] == 0x00 &&
			string(f.Payload[1:5]) == "PING" {
			pongMsg := []byte{0x00, 'P', 'O', 'N', 'G', 0x00}
			_ = c.SendData(f.ChannelID, pongMsg)
			return
		}

		if err := c.handler.WriteToChannel(f.ChannelID, f.Payload); err != nil && !errors.Is(err, pty.ErrInputFull) {
			slog.Error("Write to channel failed", "channelId", f.ChannelID, "error", err)
		}

	case protocol.TypeResize:
		var size struct {
			Cols int `json:"cols"`
			Rows int `json:"rows"`
		}
		if err := json.Unmarshal(f.Payload, &size); err != nil {
			slog.Error("Invalid resize payload", "error", err)
			return
		}
		if err := c.handler.ResizeChannel(f.ChannelID, size.Cols, size.Rows); err != nil {
			slog.Error("Resize failed", "channelId", f.ChannelID, "error", err)
		}

	case protocol.TypeCloseChannel:
		slog.Info("Closing channel", "channelId", f.ChannelID)
		c.handler.CloseChannel(f.ChannelID)
		c.fileHandler.CloseChannel(f.ChannelID)
		c.authorizer.RemoveChannel(f.ChannelID)

	case protocol.TypeResumeChannel:
		// Session resume: gateway is asking us to re-attach to an existing PTY channel.
		// If the channel is still alive, replay scrollback and send ACK.
		// If the channel is dead, send ERROR so gateway can start a new session.
		slog.Info("Resume channel request", "channelId", f.ChannelID)

		// Current protocol: ACK carries {"replayBytes": N} and exactly N bytes
		// of replayed scrollback follow as DATA, atomically with respect to
		// live output, so the gateway can tell replay from new output.
		type replayer interface {
			ReplayScrollback(channelID uint32, send func(scrollback []byte)) bool
		}
		if rp, ok := c.handler.(replayer); ok {
			replayed := rp.ReplayScrollback(f.ChannelID, func(scrollback []byte) {
				ack, _ := json.Marshal(map[string]int{"replayBytes": len(scrollback)})
				_ = c.sendFrame(&protocol.Frame{
					Type:      protocol.TypeACK,
					ChannelID: f.ChannelID,
					Payload:   ack,
				})
				const maxChunk = 32768
				for i := 0; i < len(scrollback); i += maxChunk {
					end := i + maxChunk
					if end > len(scrollback) {
						end = len(scrollback)
					}
					_ = c.SendData(f.ChannelID, scrollback[i:end])
				}
			})
			if !replayed {
				slog.Warn("Resume failed: channel not alive", "channelId", f.ChannelID)
				c.sendErrorFrame(f.ChannelID, "channel not alive")
				return
			}
			slog.Info("Resumed channel", "channelId", f.ChannelID)
			return
		}

		type scrollbacker interface {
			IsChannelAlive(channelID uint32) bool
			GetScrollback(channelID uint32) []byte
		}
		sb, ok := c.handler.(scrollbacker)
		if !ok {
			c.sendErrorFrame(f.ChannelID, "handler does not support session resume")
			return
		}

		if !sb.IsChannelAlive(f.ChannelID) {
			slog.Warn("Resume failed: channel not alive", "channelId", f.ChannelID)
			c.sendErrorFrame(f.ChannelID, "channel not alive")
			return
		}

		// Channel is alive — send ACK first, then replay scrollback
		c.sendACK(f.ChannelID)

		scrollback := sb.GetScrollback(f.ChannelID)
		if len(scrollback) > 0 {
			// Send scrollback as DATA frames (may need chunking for large buffers)
			const maxChunk = 32768
			for i := 0; i < len(scrollback); i += maxChunk {
				end := i + maxChunk
				if end > len(scrollback) {
					end = len(scrollback)
				}
				_ = c.SendData(f.ChannelID, scrollback[i:end])
			}
			slog.Info("Replayed scrollback for resumed channel",
				"channelId", f.ChannelID,
				"bytes", len(scrollback),
			)
		}

	case protocol.TypeHeartbeat:
		slog.Debug("Heartbeat received from gateway")

	case protocol.TypeDirectOffer:
		// Gateway is announcing an incoming direct session
		// Parse optional relayUrl for backend-mediated relay fallback (Strategy 3)
		var offer struct {
			SessionID        string `json:"sessionId"`
			DirectToken      string `json:"directToken"`
			ConnectTimeoutMs int    `json:"connectTimeoutMs"`
			RelayURL         string `json:"relayUrl"`
			// The user's blocked commands apply to Local terminals too.
			UserID        string             `json:"userId"`
			CommandPolicy *pty.CommandPolicy `json:"commandPolicy"`
		}
		if err := json.Unmarshal(f.Payload, &offer); err != nil {
			slog.Error("Invalid DIRECT_OFFER payload", "error", err)
			return
		}
		slog.Info("Received DIRECT_OFFER from gateway",
			"sessionId", offer.SessionID,
			"hasRelayUrl", offer.RelayURL != "",
		)

		if offer.CommandPolicy != nil {
			offer.CommandPolicy.UserID = offer.UserID
		}

		if c.directOfferHandler != nil {
			// Pre-announce session for direct TLS listener
			c.directOfferHandler(offer.SessionID, offer.DirectToken, offer.ConnectTimeoutMs, offer.CommandPolicy)
			// Also connect to relay as fallback — if the local agent can't reach
			// port 9443 (firewall/NAT), it will try the relay path instead.
			// The server agent must be connected as role=agent for the relay to pair.
			if offer.RelayURL != "" {
				go c.connectToRelay(offer.RelayURL, offer.SessionID, offer.CommandPolicy)
			}
		} else if offer.RelayURL != "" {
			// No direct listener — use relay mode instead
			go c.connectToRelay(offer.RelayURL, offer.SessionID, offer.CommandPolicy)
		} else {
			slog.Warn("Received DIRECT_OFFER but no handler registered and no relayUrl")
		}

	case protocol.TypeDirectControl:
		// Gateway is telling us to enable or disable the direct TLS listener
		var ctrl struct {
			Enabled bool `json:"enabled"`
			Port    int  `json:"port"`
		}
		if err := json.Unmarshal(f.Payload, &ctrl); err != nil {
			slog.Error("Invalid DIRECT_CONTROL payload", "error", err)
			return
		}
		slog.Info("Received DIRECT_CONTROL from gateway",
			"enabled", ctrl.Enabled,
			"port", ctrl.Port,
		)
		if c.directControlHandler != nil {
			c.directControlHandler(ctrl.Enabled, ctrl.Port)
		}

	case protocol.TypeFileList:
		if !c.fileChannelAuthorized(f.ChannelID) {
			return
		}
		slog.Debug("File list request", "channelId", f.ChannelID)
		c.fileHandler.Dispatch(f.Type, f.ChannelID, f.Payload)

	case protocol.TypeFileDownload:
		if !c.fileChannelAuthorized(f.ChannelID) {
			return
		}
		slog.Debug("File download request", "channelId", f.ChannelID)
		c.fileHandler.Dispatch(f.Type, f.ChannelID, f.Payload)

	case protocol.TypeFileUpload:
		if !c.fileChannelAuthorized(f.ChannelID) {
			return
		}
		slog.Debug("File upload chunk", "channelId", f.ChannelID)
		c.fileHandler.Dispatch(f.Type, f.ChannelID, f.Payload)

	case protocol.TypeFileOp:
		if !c.fileChannelAuthorized(f.ChannelID) {
			return
		}
		slog.Debug("File operation request", "channelId", f.ChannelID)
		c.fileHandler.Dispatch(f.Type, f.ChannelID, f.Payload)

	case protocol.TypeExec:
		// Non-interactive command execution (MCP run_command). Runs without a
		// PTY on an authorized exec channel and replies with EXEC_RESPONSE.
		if !c.fileChannelAuthorized(f.ChannelID) {
			return
		}
		var req struct {
			RequestID string `json:"requestId"`
			Command   string `json:"command"`
			Cwd       string `json:"cwd"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		if err := json.Unmarshal(f.Payload, &req); err != nil || strings.TrimSpace(req.Command) == "" {
			c.sendErrorFrame(f.ChannelID, "invalid exec request")
			return
		}

		ex, ok := c.handler.(execer)
		if !ok {
			c.sendErrorFrame(f.ChannelID, "exec not supported by this handler")
			return
		}

		timeout := time.Duration(req.TimeoutMs) * time.Millisecond
		if timeout <= 0 {
			timeout = 30 * time.Second
		} else if timeout > maxExecTimeout {
			timeout = maxExecTimeout
		}

		// Run OFF the read loop. Executing inline stalled every other frame for
		// this agent (a second command, file ops, terminal keystrokes) behind
		// one slow command, and starved ReadMessage past pongWait so the tunnel
		// dropped and reconnected mid-build. A full slot pool answers "busy"
		// immediately instead of queueing invisibly.
		select {
		case c.execSlots <- struct{}{}:
		default:
			c.sendExecResponse(f.ChannelID, req.RequestID, &pty.ExecResult{
				ExitCode: -1,
				Stderr: []byte(fmt.Sprintf(
					"agent busy: %d commands already running — retry shortly or use a background job", cap(c.execSlots))),
			}, true)
			return
		}
		go func(channelID uint32, requestID, command, cwd string) {
			defer func() { <-c.execSlots }()
			c.runExec(ex, channelID, requestID, command, cwd, timeout)
		}(f.ChannelID, req.RequestID, req.Command, req.Cwd)

	case protocol.TypeUpdateNow:
		// Super-admin "update all agents now": check the backend's served
		// version immediately instead of waiting for the hourly ticker, report
		// the outcome, then self-update (which restarts this process).
		go c.handleUpdateNow()

	case protocol.TypePolicyUpdate:
		// Updated live-terminal command policy (rule edits + approval grants)
		// for one user's open sessions. Signed by the gateway like
		// the other control frames — it carries command-exception grants.
		var upd struct {
			UserID string             `json:"userId"`
			Policy *pty.CommandPolicy `json:"policy"`
		}
		if err := json.Unmarshal(f.Payload, &upd); err != nil {
			slog.Error("Invalid POLICY_UPDATE payload", "error", err)
			return
		}
		if upd.UserID == "" || upd.Policy == nil {
			slog.Warn("POLICY_UPDATE missing userId or policy")
			return
		}
		type policyUpdater interface {
			UpdatePolicy(userID string, policy *pty.CommandPolicy) int
		}
		pu, ok := c.handler.(policyUpdater)
		if !ok {
			slog.Warn("Handler does not support policy updates")
			return
		}
		n := pu.UpdatePolicy(upd.UserID, upd.Policy)
		slog.Info("Live command policy updated",
			"userId", upd.UserID,
			"sessionsUpdated", n,
			"rules", len(upd.Policy.Rules),
			"grants", len(upd.Policy.Grants),
		)

	default:
		slog.Warn("Unknown frame type", "type", protocol.TypeName(f.Type))
	}
}

// execer is implemented by handlers that can run one non-interactive command
// (pty.Spawner).
type execer interface {
	ExecCommand(command, cwd string, timeout time.Duration, onOutput func(stream string, data []byte)) *pty.ExecResult
}

// runExec executes one command and replies with EXEC_RESPONSE. It runs on
// its own goroutine; sendFrame serializes writes under c.mu.
func (c *Connector) runExec(ex execer, channelID uint32, requestID, command, cwd string, timeout time.Duration) {
	// Stream stdout/stderr to the gateway as DATA_STREAM frames so the
	// assistant can show live output; the final EXEC_RESPONSE still carries
	// the complete, capped result.
	onOutput := func(stream string, data []byte) {
		payload, err := json.Marshal(map[string]string{
			"stream": stream,
			"data":   base64.StdEncoding.EncodeToString(data),
		})
		if err != nil {
			return
		}
		_ = c.sendFrame(&protocol.Frame{Type: protocol.TypeData, ChannelID: channelID, Payload: payload})
	}

	c.sendExecResponse(channelID, requestID, ex.ExecCommand(command, cwd, timeout, onOutput), false)
}

func (c *Connector) sendExecResponse(channelID uint32, requestID string, result *pty.ExecResult, busy bool) {
	resp, _ := json.Marshal(map[string]interface{}{
		"requestId":       requestID,
		"exitCode":        result.ExitCode,
		"stdout":          base64.StdEncoding.EncodeToString(result.Stdout),
		"stderr":          base64.StdEncoding.EncodeToString(result.Stderr),
		"durationMs":      result.DurationMs,
		"stdoutTruncated": result.StdoutTruncated,
		"stderrTruncated": result.StderrTruncated,
		"timedOut":        result.TimedOut,
		"busy":            busy,
	})
	_ = c.sendFrame(&protocol.Frame{Type: protocol.TypeExecResp, ChannelID: channelID, Payload: resp})
}

// fileChannelAuthorized enforces per-channel authorization for file operations.
// Every file frame must arrive on a channel that was authorized via OPEN_CHANNEL.
// This closes the gap where file ops previously had no channel-level check.
func (c *Connector) fileChannelAuthorized(channelID uint32) bool {
	if c.authorizer.GetChannelAuth(channelID) == nil {
		slog.Warn("File operation on unauthorized channel", "channelId", channelID)
		c.sendErrorFrame(channelID, "channel not authorized")
		return false
	}
	return true
}

// SendData sends terminal output data to the gateway for a specific channel.
func (c *Connector) SendData(channelID uint32, data []byte) error {
	buf := framePool.Get().([]byte)
	buf = buf[:0]
	buf = append(buf, protocol.TypeData)
	buf = binary.BigEndian.AppendUint32(buf, channelID)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(data)))
	buf = append(buf, data...)
	err := c.write(buf)
	framePool.Put(buf)
	return err
}

// write sends one binary message to the gateway. Every data write goes through
// here: gorilla/websocket panics when two goroutines write at once.
func (c *Connector) write(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return ErrNotConnected
	}
	return writeBinary(c.conn, data)
}

// writeBinary writes with a deadline. A failed or timed-out write leaves the
// stream unusable, so the socket is closed to let the read loop reconnect.
// The caller must hold the lock that guards conn's writes.
func writeBinary(conn *websocket.Conn, data []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(dataWriteWait))
	if err := conn.WriteMessage(websocket.BinaryMessage, data); err != nil {
		_ = conn.Close()
		return err
	}
	return nil
}

// sendDirectReady tells the gateway where the direct listener can be reached.
func (c *Connector) sendDirectReady(port int, certFP string) {
	host := c.cfg.DirectListenerHost
	if host == "" {
		host = detectExternalIP()
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"host":            host,
		"port":            port,
		"certFingerprint": certFP,
	})
	if err := c.sendFrame(&protocol.Frame{Type: protocol.TypeDirectReady, Payload: payload}); err != nil {
		slog.Warn("Could not send DIRECT_READY", "error", err)
		return
	}
	slog.Info("Sent DIRECT_READY to gateway", "host", host, "port", port)
}

// SendClose notifies the gateway that a channel has been closed.
func (c *Connector) SendClose(channelID uint32) error {
	return c.sendFrame(&protocol.Frame{
		Type:      protocol.TypeCloseChannel,
		ChannelID: channelID,
	})
}

// SendCommandEvent sends a structured command audit record to the
// gateway over the persistent control tunnel. Used for ALL session modes
// (cloud relay, reverse-tunnel relay, direct) because the backend ingests
// command events on the agent connection, not the per-session data path.
func (c *Connector) SendCommandEvent(channelID uint32, payload []byte) error {
	return c.sendFrame(&protocol.Frame{
		Type:      protocol.TypeCommandEvent,
		ChannelID: channelID,
		Payload:   payload,
	})
}

func (c *Connector) sendACK(channelID uint32) {
	_ = c.sendFrame(&protocol.Frame{
		Type:      protocol.TypeACK,
		ChannelID: channelID,
	})
}

func (c *Connector) sendErrorFrame(channelID uint32, msg string) {
	_ = c.sendFrame(&protocol.Frame{
		Type:      protocol.TypeError,
		ChannelID: channelID,
		Payload:   []byte(msg),
	})
}

func (c *Connector) sendFrame(f *protocol.Frame) error {
	return c.write(protocol.Encode(f))
}

func (c *Connector) heartbeatLoop(ctx context.Context, conn *websocket.Conn) {
	ticker := time.NewTicker(pingPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// 1) Transport-level WebSocket PING control frame. This is the part
			// proxies/CDNs (e.g. Cloudflare) actually count as activity — an
			// app-level heartbeat frame does NOT keep the link from being
			// reaped, and only a PONG reply refreshes our read deadline.
			// WriteControl is safe to call concurrently with other writers.
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
				slog.Warn("WebSocket ping failed — connection likely dead", "error", err)
				_ = conn.Close() // unblock ReadMessage so Run() reconnects
				return
			}

			// 2) App-level HEARTBEAT frame — the gateway tracks lastHeartbeat
			// off this for its own (slower) staleness timeout. Kept for
			// backward compatibility with the existing backend timeout.
			if err := c.sendFrame(&protocol.Frame{Type: protocol.TypeHeartbeat}); err != nil {
				slog.Error("Heartbeat send failed", "error", err)
				_ = conn.Close()
				return
			}
			slog.Debug("Heartbeat + WS ping sent")
		}
	}
}

func (c *Connector) metricsLoop(ctx context.Context) {
	if c.metrics == nil {
		return
	}

	interval := time.Duration(c.cfg.MetricsIntervalSec) * time.Second
	if interval < time.Second {
		interval = 5 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			payload := c.metrics()
			if len(payload) == 0 {
				continue
			}
			if err := c.sendFrame(&protocol.Frame{Type: protocol.TypeMetrics, Payload: payload}); err != nil {
				slog.Error("Metrics send failed", "error", err)
				return
			}
		}
	}
}

// parseJWTExpiry extracts the exp claim from a JWT without verifying the signature.
// This is safe because we only use it to schedule rotation timing on our own token.
func parseJWTExpiry(token string) (time.Time, error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return time.Time{}, fmt.Errorf("invalid JWT: expected 3 parts, got %d", len(parts))
	}

	// Decode the payload (second part), handling missing padding
	payload := parts[1]
	if m := len(payload) % 4; m != 0 {
		payload += strings.Repeat("=", 4-m)
	}
	decoded, err := base64.URLEncoding.DecodeString(payload)
	if err != nil {
		return time.Time{}, fmt.Errorf("decode JWT payload: %w", err)
	}

	var claims struct {
		Exp json.Number `json:"exp"`
	}
	if err := json.Unmarshal(decoded, &claims); err != nil {
		return time.Time{}, fmt.Errorf("parse JWT claims: %w", err)
	}

	if claims.Exp.String() == "" {
		return time.Time{}, fmt.Errorf("JWT missing exp claim")
	}

	expUnix, err := claims.Exp.Int64()
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid exp claim: %w", err)
	}

	return time.Unix(expUnix, 0), nil
}

const (
	// minRenewalWait keeps a token with a short rest of life, or one a wrong
	// clock takes for short, from being renewed over and over.
	minRenewalWait = time.Minute
	// expiredRenewalWait is for a token that looks expired although the gateway
	// just accepted it: the clock of this server is ahead.
	expiredRenewalWait = time.Hour
	renewalRetry       = 30 * time.Second
	maxRenewalRetry    = 15 * time.Minute
)

// renewalWait is the time until 75% of the rest of the token's life has passed.
func renewalWait(token string, now time.Time) (time.Duration, error) {
	expires, err := parseJWTExpiry(token)
	if err != nil {
		return 0, err
	}
	left := expires.Sub(now)
	if left <= 0 {
		return expiredRenewalWait, nil
	}
	return max(time.Duration(float64(left)*0.75), minRenewalWait), nil
}

// proactiveTokenRotation renews the token ahead of its end for as long as the
// connection lasts. It used to do so once, so a connection that lasted longer
// than two tokens ended up with an expired one, and the next dial was refused.
// Renewal after a refusal, in Run, remains the fallback.
func (c *Connector) proactiveTokenRotation(ctx context.Context) {
	c.renewTokens(ctx, renewalWait, renewalRetry)
}

func (c *Connector) renewTokens(ctx context.Context, waitFor func(string, time.Time) (time.Duration, error), retry time.Duration) {
	wait, err := waitFor(c.cfg.AgentToken, time.Now())
	for failures := 0; err == nil; {
		slog.Debug("Token renewal scheduled", "in", wait.Round(time.Second))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		newToken, renewErr := auth.RefreshToken(c.cfg)
		if ctx.Err() != nil {
			// The connection is gone, and Run may be renewing by now.
			return
		}
		if renewErr != nil {
			// Not urgent: this connection does not depend on it, and the gateway
			// also exchanges an expired token.
			wait = min(retry<<min(failures, 10), maxRenewalRetry)
			wait += time.Duration(float64(wait) * 0.25 * (2*rand.Float64() - 1))
			failures++
			slog.Warn("Token renewal failed", "error", renewErr, "failures", failures, "retryIn", wait.Round(time.Second))
			continue
		}

		failures = 0
		c.cfg.AgentToken = newToken
		if saveErr := c.cfg.SaveToken(newToken); saveErr != nil {
			slog.Warn("Could not save the renewed token", "error", saveErr)
		}
		wait, err = waitFor(newToken, time.Now())
		slog.Info("Token renewed", "nextIn", wait.Round(time.Second))
	}
	slog.Warn("Token renewal stopped: its end is not readable", "error", err)
}

// maybeRefreshToken attempts to rotate the agent JWT before reconnecting.
// Returns true if rotation succeeded and token was updated.
// SECURITY: Uses current JWT in Authorization header to get a fresh token.
func (c *Connector) maybeRefreshToken() bool {
	newToken, err := auth.RefreshToken(c.cfg)
	if err != nil {
		slog.Warn("Token refresh failed, will retry with current token", "error", err)
		return false
	}

	c.cfg.AgentToken = newToken
	// Persist the new token to disk
	if err := c.cfg.SaveToken(newToken); err != nil {
		slog.Warn("Could not persist refreshed token", "error", err)
	} else {
		slog.Info("Agent token rotated successfully")
	}
	return true
}

// autoReRegister performs a fresh registration to recover from expired/invalid JWTs.
//
// Strategy (in order):
//  1. Cert-based re-registration: Signs a challenge with the private key of the
//     agent's certificate. No secret or valid JWT needed. Works for both
//     install-token and legacy flows.
//  2. Legacy secret re-registration: Falls back to stored RegistrationSecret
//     if cert-based fails (e.g., cert file missing/corrupted).
//
// The backend is idempotent — it reuses the existing agent record, so we don't
// get duplicate server cards.
func (c *Connector) autoReRegister() error {
	// Strategy 1: Cert-based re-registration (preferred)
	if c.cfg.HasMTLS() && c.cfg.AgentID != "" {
		slog.Info("Attempting cert-based re-registration",
			"gateway", c.cfg.GatewayURL,
			"agentId", c.cfg.AgentID,
		)
		if err := auth.ReRegisterWithCert(c.cfg); err != nil {
			slog.Warn("Cert-based re-registration failed, trying legacy", "error", err)
		} else {
			// Success — re-initialize security components
			c.reinitAfterReRegistration()
			return nil
		}
	}

	// Strategy 2: Legacy secret re-registration (fallback)
	if c.cfg.RegistrationSecret == "" {
		return fmt.Errorf("no registration secret stored and cert-based re-registration failed — manual re-registration required")
	}

	slog.Info("Auto-re-registering with gateway (legacy secret)",
		"gateway", c.cfg.GatewayURL,
		"hostname", c.cfg.AgentName,
	)

	// Temporarily swap AgentToken with the registration secret for Register()
	savedToken := c.cfg.AgentToken
	c.cfg.AgentToken = c.cfg.RegistrationSecret

	err := auth.Register(c.cfg)
	if err != nil {
		// Restore the old token on failure
		c.cfg.AgentToken = savedToken
		return fmt.Errorf("auto-re-registration failed: %w", err)
	}

	c.reinitAfterReRegistration()
	return nil
}

// reinitAfterReRegistration re-initializes command verifier and authorizer
// after a successful re-registration with fresh credentials.
func (c *Connector) reinitAfterReRegistration() {
	// Re-initialize command verifier with potentially new signing key
	if c.cfg.HasCommandSigning() {
		v, verErr := security.NewCommandVerifier(c.cfg.CommandSigningKey)
		if verErr != nil {
			slog.Warn("Command signing re-init failed after re-registration", "error", verErr)
		} else {
			c.verifier = v
		}
	}

	// Update authorizer with new agent identity
	c.authorizer = security.NewAgentAuthorizer(c.cfg.AgentID, c.cfg.OrgID, c.cfg.ServerID)

	slog.Info("Auto-re-registration complete", "newAgentId", c.cfg.AgentID)
}

var relayChannelCounter atomic.Uint32

func init() {
	// Start relay channel IDs at 20000 to avoid collision with gateway (1-9999) and direct (10000+)
	relayChannelCounter.Store(20000)
}

func allocateRelayChannelID() uint32 {
	return relayChannelCounter.Add(1)
}

// connectToRelay dials the backend relay WebSocket and bridges it to a local PTY.
// This is the Strategy 3 path: both agents connect outbound to the backend,
// which acts as a dumb byte pipe. No inbound port needed on the server agent.
//
// SECURITY: Agent JWT sent via Authorization header.
// Binary frame protocol used over WebSocket (same as direct TLS mode).
func (c *Connector) connectToRelay(relayURL, sessionID string, policy *pty.CommandPolicy) {
	slog.Info("Connecting to relay", "relayUrl", relayURL, "sessionId", sessionID)

	// Ensure agent token is fresh before relay auth — avoids "jwt expired" rejections.
	// The relay endpoint verifies the agent JWT independently of the gateway WS.
	_ = c.maybeRefreshToken()

	// Build WSS URL with role=agent query param
	wsURL := strings.Replace(relayURL, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL += "?role=agent"

	// SECURITY: Auth via Authorization header (not query param)
	header := http.Header{}
	header.Set("Authorization", "Bearer "+c.cfg.AgentToken)

	dialer := websocket.Dialer{
		HandshakeTimeout:  10 * time.Second,
		EnableCompression: false,
	}

	conn, _, err := dialer.Dial(wsURL, header)
	if err != nil {
		slog.Error("Relay dial failed", "error", err, "sessionId", sessionID)
		return
	}
	defer conn.Close()

	// PERFORMANCE: Disable Nagle, grow TCP buffers, enable keepalive (TLS-aware)
	configureTCPConn(conn)

	slog.Info("Connected to relay, waiting for the local agent", "sessionId", sessionID)

	// Do not spawn a shell until the relay has paired us with the local agent.
	// Spawning eagerly left an orphan 80x24 shell running for the whole pair
	// timeout whenever the local agent took the direct TLS path instead, and
	// the shell was opened at 80x24 regardless of the browser's real size.
	//
	// A current local agent sends a RESIZE frame as soon as it dials; the relay
	// buffers it until both sides are present and then sends us a text
	// `{"type":"paired"}` notice. An older local agent sends nothing before our
	// ACK, so the notice alone opens the PTY at the default size and the
	// browser's first resize corrects it.
	cols, rows := relayWaitForLocalAgent(conn, sessionID)
	if cols == 0 {
		return
	}

	channelID := allocateRelayChannelID()
	done := make(chan struct{})
	var doneOnce sync.Once
	closeDone := func() { doneOnce.Do(func() { close(done) }) }

	// PTY output → relay WebSocket (outbound to local agent)
	// IMPORTANT: Register output override BEFORE opening the channel to avoid
	// a race where PTY output goes to the gateway tunnel instead of the relay.
	var relayWriteMu sync.Mutex
	relayWrite := func(data []byte) error {
		relayWriteMu.Lock()
		defer relayWriteMu.Unlock()
		return writeBinary(conn, data)
	}
	// outputCh is never closed: a PTY callback already past its lookup may
	// still send after the session ends, and a send on a closed channel panics
	// the whole agent. `done` ends both sides instead.
	outputCh := make(chan []byte, 512)
	go func() {
		defer closeDone()

		for {
			select {
			case <-done:
				return
			case data := <-outputCh:
				if data == nil { // the shell exited and everything before was sent
					_ = relayWrite(protocol.Encode(&protocol.Frame{Type: protocol.TypeCloseChannel, ChannelID: channelID}))
					return
				}
				if err := relayWrite(protocol.Encode(&protocol.Frame{
					Type:      protocol.TypeData,
					ChannelID: channelID,
					Payload:   data,
				})); err != nil {
					slog.Debug("Relay: write failed", "error", err)
					return
				}
			}
		}
	}()
	defer closeDone()

	// Register channel output override on the spawner BEFORE opening the channel
	type channelOutputRegistrar interface {
		RegisterChannelOutput(channelID uint32, cb func(channelID uint32, data []byte))
		UnregisterChannelOutput(channelID uint32)
	}
	if reg, ok := c.handler.(channelOutputRegistrar); ok {
		reg.RegisterChannelOutput(channelID, func(chID uint32, data []byte) {
			// Copy data to avoid race with PTY read buffer reuse
			buf := make([]byte, len(data))
			copy(buf, data)
			select {
			case outputCh <- buf:
			case <-done:
			}
		})
		defer reg.UnregisterChannelOutput(channelID)
	} else {
		slog.Error("Relay: handler does not support per-channel output routing")
		return
	}

	// Associate this channel with the backend sessionId for command-audit
	// attribution. The backend resolves user/server from the session.
	type sessionTracker interface {
		SetChannelSession(channelID uint32, sessionID string)
	}
	if st, ok := c.handler.(sessionTracker); ok {
		st.SetChannelSession(channelID, sessionID)
	}

	// Now open the PTY channel — output override is already registered
	if err := c.handler.OpenChannel(channelID, cols, rows, policy); err != nil {
		slog.Error("Relay: failed to open PTY channel", "error", err, "sessionId", sessionID)
		return
	}

	// End the session with its shell. Nothing did before: after `exit` the
	// terminal stayed open and dead until the user closed it.
	go func() {
		select {
		case <-channelExited(c.handler, channelID):
			select {
			case outputCh <- nil:
			case <-done:
			}
		case <-done:
		}
	}()

	// Send ACK to local agent (via relay) so it knows the channel is ready
	ackFrame := protocol.Encode(&protocol.Frame{
		Type:      protocol.TypeACK,
		ChannelID: channelID,
	})
	if err := relayWrite(ackFrame); err != nil {
		slog.Error("Relay: failed to send ACK", "error", err)
		c.handler.CloseChannel(channelID)
		return
	}

	// Relay WebSocket → PTY (inbound from local agent)
	// File handler for relay: sends responses back through the relay WebSocket
	relayFileHandler := fileops.NewHandler(func(_ uint32, data []byte) error {
		return relayWrite(data)
	}).RunAs(c.cfg.RunAsUser)
	defer relayFileHandler.Cleanup()

	extend := func(string) error { return conn.SetReadDeadline(time.Now().Add(relayPongWait)) }
	_ = extend("")
	conn.SetPongHandler(extend)
	go pingRelay(conn, done)
	go func() {
		defer closeDone()
		for {
			msgType, message, err := conn.ReadMessage()
			if err != nil {
				slog.Debug("Relay: read from relay failed", "error", err)
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(relayPongWait))

			// Text messages are relay control notices, never terminal frames.
			if msgType == websocket.TextMessage || len(message) < protocol.HeaderSize {
				continue
			}

			frame, err := protocol.Decode(message)
			if err != nil {
				slog.Debug("Relay: invalid frame from local agent", "error", err)
				continue
			}

			switch frame.Type {
			case protocol.TypeData:
				// Intercept frontend latency measurement PING messages
				// Frontend sends \x00PING\x00 every 5s for latency tracking
				// Respond with \x00PONG\x00 without forwarding to PTY
				if len(frame.Payload) == 6 && frame.Payload[0] == 0x00 && frame.Payload[5] == 0x00 &&
					string(frame.Payload[1:5]) == "PING" {
					pongMsg := []byte{0x00, 'P', 'O', 'N', 'G', 0x00}
					pongFrame := protocol.Encode(&protocol.Frame{
						Type:      protocol.TypeData,
						ChannelID: channelID,
						Payload:   pongMsg,
					})
					if err := relayWrite(pongFrame); err != nil {
						slog.Debug("Relay: failed to send PONG", "error", err)
					}
					continue
				}

				if err := c.handler.WriteToChannel(channelID, frame.Payload); err != nil && !errors.Is(err, pty.ErrInputFull) {
					slog.Error("Relay: write to PTY failed", "error", err)
					return
				}
			case protocol.TypeResize:
				var size struct {
					Cols int `json:"cols"`
					Rows int `json:"rows"`
				}
				if err := json.Unmarshal(frame.Payload, &size); err == nil {
					_ = c.handler.ResizeChannel(channelID, size.Cols, size.Rows)
				}
			case protocol.TypeCloseChannel:
				slog.Info("Relay: local agent closed channel", "sessionId", sessionID)
				return
			case protocol.TypeFileList, protocol.TypeFileDownload, protocol.TypeFileUpload, protocol.TypeFileOp:
				relayFileHandler.Dispatch(frame.Type, frame.ChannelID, frame.Payload)
			}
		}
	}()

	// Wait for either side to finish
	<-done
	c.handler.CloseChannel(channelID)
	slog.Info("Relay session ended", "sessionId", sessionID)
}

// channelExited returns the handler's exit signal for a channel, or nil, which
// blocks forever, when the handler has none.
func channelExited(h ChannelHandler, channelID uint32) <-chan struct{} {
	if e, ok := h.(interface {
		ChannelExited(channelID uint32) <-chan struct{}
	}); ok {
		return e.ChannelExited(channelID)
	}
	return nil
}

// handleUpdateNow answers an UPDATE_NOW control frame. The report goes out
// BEFORE the download starts: a successful update ends in restartSelf(), after
// which this socket is gone.
func (c *Connector) handleUpdateNow() {
	current := strings.TrimPrefix(updater.Version, "v")
	report := map[string]string{"version": current}

	latest, err := updater.LatestVersion(c.cfg.UpdateCheckURL)
	switch {
	case !updater.IsRelease(current):
		report["status"] = "skipped"
		report["message"] = "development build, auto-update disabled"
	case err != nil:
		report["status"] = "failed"
		report["message"] = err.Error()
	case !updater.IsNewer(latest, current):
		report["status"] = "up-to-date"
		report["latest"] = latest
	case !c.cfg.AutoUpdate:
		// The owner of the server decides, also about an update WarnHack asks for.
		report["status"] = "skipped"
		report["latest"] = latest
		report["message"] = "automatic updates are turned off on this server (AUTO_UPDATE)"
	default:
		report["status"] = "updating"
		report["latest"] = latest
	}

	payload, _ := json.Marshal(report)
	if err := c.sendFrame(&protocol.Frame{Type: protocol.TypeUpdateNow, ChannelID: 0, Payload: payload}); err != nil {
		slog.Warn("UPDATE_NOW: failed to send report", "error", err)
	}
	slog.Info("UPDATE_NOW received", "status", report["status"], "current", current, "latest", latest)

	if report["status"] == "updating" {
		if !updater.UpdateNow(c.cfg.UpdateCheckURL, c.updateHost) {
			// Download or replace failed (or the 10-minute update-loop guard
			// kicked in). Tell the gateway so the admin sees it.
			payload, _ := json.Marshal(map[string]string{
				"version": current, "latest": latest, "status": "failed",
				"message": "update did not apply; see agent log",
			})
			_ = c.sendFrame(&protocol.Frame{Type: protocol.TypeUpdateNow, ChannelID: 0, Payload: payload})
		}
	}
}

// Variables for the tests.
var relayPingPeriod, relayPongWait = pingPeriod, pongWait

// pingRelay asks for the PONGs that keep the read deadline of a relay connection
// from passing. When the path to the backend broke silently, the shell used to
// run on without its user until TCP gave up, 5 to 15 minutes later.
func pingRelay(conn *websocket.Conn, done <-chan struct{}) {
	ticker := time.NewTicker(relayPingPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
				_ = conn.Close()
				return
			}
		}
	}
}

// relayPairWait bounds how long a relay connection waits for the local agent.
// The backend relay closes unpaired sides after 30s, so this only guards
// against a relay that never answers at all.
const relayPairWait = 60 * time.Second

// relayWaitForLocalAgent blocks until the backend relay reports the local
// agent is paired (text notice) or the local agent's first RESIZE frame
// arrives, and returns the PTY size to open with. It returns 0, 0 when the
// relay closed first, so the caller spawns no shell at all.
func relayWaitForLocalAgent(conn *websocket.Conn, sessionID string) (cols, rows int) {
	cols, rows = 80, 24
	_ = conn.SetReadDeadline(time.Now().Add(relayPairWait))
	defer conn.SetReadDeadline(time.Time{})

	for {
		msgType, message, err := conn.ReadMessage()
		if err != nil {
			slog.Info("Relay: closed before the local agent paired, no shell spawned",
				"sessionId", sessionID, "error", err)
			return 0, 0
		}
		if msgType == websocket.TextMessage {
			// `{"type":"paired"}` from the backend relay.
			return cols, rows
		}
		if len(message) < protocol.HeaderSize {
			continue
		}
		frame, err := protocol.Decode(message)
		if err != nil {
			continue
		}
		switch frame.Type {
		case protocol.TypeResize:
			var size struct {
				Cols int `json:"cols"`
				Rows int `json:"rows"`
			}
			if json.Unmarshal(frame.Payload, &size) == nil && size.Cols > 0 && size.Rows > 0 {
				cols, rows = size.Cols, size.Rows
			}
			// Only the local agent sends frames, and the relay forwards them
			// only once paired — so this is proof of pairing as well.
			return cols, rows
		case protocol.TypeCloseChannel:
			return 0, 0
		}
	}
}

// configureTCPConn applies low-latency and keepalive settings to the raw TCP
// socket backing a WebSocket connection.
//
// IMPORTANT: on the mTLS path, gorilla's UnderlyingConn() returns a *tls.Conn,
// not a *net.TCPConn — so the previous direct *net.TCPConn assertion silently
// failed and NoDelay/buffers were never applied in production. This unwraps the
// TLS connection via NetConn() (Go 1.18+) to reach the real socket.
//
// TCP keepalive is an OS-level backstop for half-open detection; the primary
// mechanism is the WebSocket ping/pong + read deadline.
func configureTCPConn(conn *websocket.Conn) {
	var tcp *net.TCPConn
	switch u := conn.UnderlyingConn().(type) {
	case *net.TCPConn:
		tcp = u
	case *tls.Conn:
		if nc, ok := u.NetConn().(*net.TCPConn); ok {
			tcp = nc
		}
	}
	if tcp == nil {
		return
	}
	_ = tcp.SetNoDelay(true)
	_ = tcp.SetReadBuffer(256 * 1024)  // 256KB
	_ = tcp.SetWriteBuffer(256 * 1024) // 256KB
	_ = tcp.SetKeepAlive(true)
	_ = tcp.SetKeepAlivePeriod(30 * time.Second)
}

func buildWSURL(cfg *config.Config) string {
	base := cfg.GatewayURL
	base = strings.Replace(base, "https://", "wss://", 1)
	base = strings.Replace(base, "http://", "ws://", 1)
	return strings.TrimRight(base, "/") + "/ws/agent"
}

// detectExternalIP returns the public-facing IP address of this host.
// On cloud instances (AWS, GCP, etc.), it queries the metadata service
// for the public IP. Falls back to the first non-loopback IPv4 address.
func detectExternalIP() string {
	// Try AWS EC2 metadata service (IMDSv2) for public IP
	if ip := queryAWSPublicIP(); ip != "" {
		return ip
	}

	// Try external IP detection as fallback
	if ip := queryExternalIP(); ip != "" {
		return ip
	}

	// Last resort: first non-loopback interface IP (may be private)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "0.0.0.0"
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && !ipNet.IP.IsLoopback() && ipNet.IP.To4() != nil {
			return ipNet.IP.String()
		}
	}
	return "0.0.0.0"
}

// queryAWSPublicIP tries AWS EC2 IMDSv2 metadata to get the public IPv4.
func queryAWSPublicIP() string {
	client := &http.Client{Timeout: 2 * time.Second}

	// IMDSv2: get token first
	tokenReq, _ := http.NewRequest("PUT", "http://169.254.169.254/latest/api/token", nil)
	tokenReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "30")
	tokenResp, err := client.Do(tokenReq)
	if err != nil {
		return ""
	}
	defer tokenResp.Body.Close()
	token, _ := io.ReadAll(tokenResp.Body)
	if len(token) == 0 {
		return ""
	}

	// Get public IPv4
	ipReq, _ := http.NewRequest("GET", "http://169.254.169.254/latest/meta-data/public-ipv4", nil)
	ipReq.Header.Set("X-aws-ec2-metadata-token", string(token))
	ipResp, err := client.Do(ipReq)
	if err != nil {
		return ""
	}
	defer ipResp.Body.Close()
	if ipResp.StatusCode != 200 {
		return ""
	}
	ip, _ := io.ReadAll(ipResp.Body)
	result := strings.TrimSpace(string(ip))
	if net.ParseIP(result) != nil {
		return result
	}
	return ""
}

// queryExternalIP tries a public IP detection service as fallback.
func queryExternalIP() string {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	ip, _ := io.ReadAll(resp.Body)
	result := strings.TrimSpace(string(ip))
	if net.ParseIP(result) != nil {
		return result
	}
	return ""
}
