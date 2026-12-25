// Package server provides the localhost WebSocket server for the local agent.
// It accepts browser connections, validates signed configs, and bridges SSH.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/auth"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/config"
	directpkg "github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/direct"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/security"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/session"
	sshbridge "github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/ssh"
	"github.com/gorilla/websocket"
)

// Server is the localhost WebSocket server.
type Server struct {
	cfg      *config.Config
	upgrader websocket.Upgrader
	limiter  *security.RateLimiter
	sessions *security.SessionCounter

	mu        sync.Mutex
	terminals map[*websocket.Conn]func(text string)
}

// configTimeout is how long a new connection may take to send its signed config.
// Connections that never did used to hold a session slot for good.
var configTimeout = 20 * time.Second

// Close codes the web app understands (the web app).
const (
	closeShellExited = 4009
	closeLost        = websocket.CloseInternalServerErr // reconnects
)

// New creates a new WebSocket server.
func New(cfg *config.Config) *Server {
	return &Server{
		cfg: cfg,
		upgrader: websocket.Upgrader{
			CheckOrigin:     security.CheckOrigin,
			ReadBufferSize:  32768,
			WriteBufferSize: 32768,
		},
		limiter:  security.NewRateLimiter(cfg.MaxSessionsPerMinute),
		sessions: security.NewSessionCounter(cfg.MaxConcurrentSessions),

		terminals: make(map[*websocket.Conn]func(string)),
	}
}

// Busy reports whether a session is open.
func (s *Server) Busy() bool { return s.sessions.Count() > 0 }

// Notify prints a message from the agent in every open terminal.
func (s *Server) Notify(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, show := range s.terminals {
		go show("\r\n\x1b[33m[WarnHack] " + message + "\x1b[0m\r\n")
	}
}

// addTerminal makes Notify reach a terminal until the returned func is called.
func (s *Server) addTerminal(conn *websocket.Conn, show func(text string)) (remove func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.terminals[conn] = show
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.terminals, conn)
	}
}

// endTerminal tells the browser why the session is over. Without a reason the
// web app takes it for a network problem and opens a new shell. show must be
// the terminal's serialised writer.
func endTerminal(conn *websocket.Conn, shellExited bool, show func(text string)) {
	code, reason := closeLost, "Connection to the server lost"
	if shellExited {
		code, reason = closeShellExited, "Shell exited"
		show("\r\n\x1b[31m[Remote session ended]\x1b[0m\r\n")
	}
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	// The browser answers with its own close, which ends the read loop.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
}

// Handler returns the HTTP handler for WebSocket upgrades.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleWS)
	mux.HandleFunc("/health", s.handleHealth)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = "*"
	} else if !security.CheckOrigin(r) {
		origin = "http://localhost:3000"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept")
	w.Header().Set("Access-Control-Max-Age", "86400")

	// Handle preflight OPTIONS request
	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":     "ok",
		"sessions":   s.sessions.Count(),
		"isEnrolled": s.cfg.IsEnrolled(),
		"agentId":    s.cfg.AgentID,
	})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	// First, so that a website cannot use up the connections of the web app.
	if !s.upgrader.CheckOrigin(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// Rate limit check
	if !s.limiter.Allow() {
		slog.Warn("Rate limited")
		http.Error(w, "Too many connections", http.StatusTooManyRequests)
		return
	}

	// Session limit check
	if err := s.sessions.Acquire(); err != nil {
		slog.Warn("Session limit reached", "error", err)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.sessions.Release()
		slog.Error("WebSocket upgrade failed", "error", err)
		return
	}

	// PERFORMANCE: Disable Nagle's algorithm for low-latency keystroke delivery
	if tcpConn, ok := conn.UnderlyingConn().(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}

	slog.Info("Browser connected", "remote", r.RemoteAddr)

	go s.handleSession(conn)
}

func (s *Server) handleSession(conn *websocket.Conn) {
	defer func() {
		conn.Close()
		s.sessions.Release()
	}()

	// Configure WebSocket keepalive — prevents proxies/NAT from killing idle connections
	conn.SetReadDeadline(time.Now().Add(configTimeout))
	conn.SetPongHandler(func(string) error {
		// Reset read deadline on pong (not used since we have no read deadline, but good practice)
		return nil
	})

	// Start keepalive ping goroutine
	pingDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pingDone:
				return
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
					slog.Debug("Ping failed, browser likely disconnected", "error", err)
					return
				}
			}
		}
	}()
	defer close(pingDone)

	// Step 1: Read first message — must be the signed config
	_, msg, err := conn.ReadMessage()
	if err != nil {
		slog.Error("Failed to read initial message", "error", err)
		return
	}
	conn.SetReadDeadline(time.Time{}) // No read deadline for terminal sessions

	var connectMsg auth.ConnectMessage
	if err := json.Unmarshal(msg, &connectMsg); err != nil {
		sendError(conn, "Invalid connect message format")
		return
	}

	// Step 2: Validate signed config JWT
	sessCfg, err := auth.ValidateSignedConfig(connectMsg.SignedConfig, s.cfg.SigningSecret)
	if err != nil {
		slog.Error("Config validation failed", "error", err)
		sendError(conn, fmt.Sprintf("Invalid config: %s", err))
		return
	}

	sshCfg := sessCfg.SSH

	// Override cols/rows from connect message if provided
	if connectMsg.Cols > 0 {
		sshCfg.Cols = connectMsg.Cols
	}
	if connectMsg.Rows > 0 {
		sshCfg.Rows = connectMsg.Rows
	}

	slog.Info("Config validated",
		"host", sshCfg.Host,
		"port", sshCfg.Port,
		"user", sshCfg.Username,
		"sessionId", sessCfg.SessionID,
		"hasHostKeyFP", sessCfg.HostKeyFingerprint != "",
		"hasRevocationURL", sessCfg.RevocationCheckURL != "",
		"hasDirectToken", sessCfg.DirectToken != "",
		"hasRelayUrl", sessCfg.RelayURL != "",
		"authMethod", func() string {
			if sshCfg.PrivateKey != "" {
				return "privateKey"
			}
			if sshCfg.Password != "" {
				return "password"
			}
			return "none"
		}(),
	)

	// Start revocation poller context (shared by all modes)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cols := connectMsg.Cols
	if cols == 0 {
		cols = 80
	}
	rows := connectMsg.Rows
	if rows == 0 {
		rows = 24
	}

	// Step 3: Try direct mode first if config contains direct fields
	hasDirect := sessCfg.DirectToken != "" && sessCfg.ServerAgentHost != "" && sessCfg.ServerAgentPort > 0
	if hasDirect {
		directCfg := &directpkg.Config{
			SessionID:            sessCfg.SessionID,
			DirectToken:          sessCfg.DirectToken,
			ServerAgentHost:      sessCfg.ServerAgentHost,
			ServerAgentPort:      sessCfg.ServerAgentPort,
			ServerAgentCertFP:    sessCfg.ServerAgentCertFP,
			FallbackSessionToken: sessCfg.FallbackSessionToken,
			RevocationCheckURL:   sessCfg.RevocationCheckURL,
		}

		directConn, channelID, err := directpkg.Connect(directCfg, cols, rows)
		if err == nil {
			s.serveBridge(ctx, cancel, conn, "direct", directConn, channelID, sessCfg, connectMsg.SignedConfig)
			return
		}
		slog.Warn("Direct connect failed, trying relay fallback",
			"error", err,
			"sessionId", sessCfg.SessionID,
			"hasRelayUrl", sessCfg.RelayURL != "",
		)
	}

	// Step 3a: Relay path — after a failed direct attempt, or as the primary
	// path when the config has no direct TLS fields. The directToken is
	// one-time use, so the relay is tried at most once.
	if sessCfg.RelayURL != "" && sessCfg.DirectToken != "" {
		relayConn, relayChanID, relayErr := directpkg.ConnectViaRelay(
			sessCfg.RelayURL, sessCfg.DirectToken, cols, rows,
		)
		if relayErr == nil {
			s.serveBridge(ctx, cancel, conn, "relay", relayConn, relayChanID, sessCfg, connectMsg.SignedConfig)
			return
		}
		slog.Warn("Relay connect failed, falling back to SSH",
			"error", relayErr,
			"sessionId", sessCfg.SessionID,
		)
	}

	// Step 3b: SSH fallback (or primary if no direct config)
	// Shared write mutex for the WebSocket connection — gorilla/websocket is NOT
	// safe for concurrent writes. Both SSH output and SFTP file handler responses
	// write to the same connection, so they must be serialized.
	var wsMu sync.Mutex
	show := func(text string) {
		wsMu.Lock()
		defer wsMu.Unlock()
		_ = conn.WriteMessage(websocket.BinaryMessage, []byte(text))
	}

	// Establish SSH connection
	bridge, err := sshbridge.Connect(sshCfg, sessCfg.HostKeyFingerprint,
		// onData: forward SSH output to browser
		func(data []byte) {
			wsMu.Lock()
			err := conn.WriteMessage(websocket.BinaryMessage, data)
			wsMu.Unlock()
			if err != nil {
				slog.Debug("Failed to send to browser", "error", err)
			}
		},
		// onClose: SSH session ended
		func(shellExited bool) { endTerminal(conn, shellExited, show) },
	)

	if err != nil {
		slog.Error("SSH connection failed", "error", err)
		sendError(conn, fmt.Sprintf("SSH connection failed: %s", err))
		return
	}

	defer bridge.Close()
	defer s.addTerminal(conn, show)()

	// Initialize SFTP file handler for file transfer over SSH
	var fileHandler *sshbridge.FileHandler
	if sshClient := bridge.Client(); sshClient != nil {
		fh, fhErr := sshbridge.NewFileHandlerWithMutex(sshClient, conn, &wsMu)
		if fhErr != nil {
			slog.Warn("SFTP file handler init failed (file transfer unavailable)", "error", fhErr)
		} else {
			fileHandler = fh
			defer fileHandler.Close()
		}
	}

	// Clear sensitive credentials from memory
	sshCfg.PrivateKey = ""
	sshCfg.Password = ""

	// Step 4: Start revocation poller (if URL present)
	session.StartRevocationPoller(ctx, sessCfg.RevocationCheckURL, connectMsg.SignedConfig, cancel)

	// Watch for revocation — close bridge and WebSocket when context is cancelled
	go func() {
		<-ctx.Done()
		slog.Info("Session context cancelled, closing bridge and WebSocket")
		bridge.Close()
		conn.Close()
	}()

	// Send success message
	wsMu.Lock()
	conn.WriteMessage(websocket.TextMessage, []byte(`{"status":"connected","mode":"local"}`))
	wsMu.Unlock()

	// Step 5: Read loop — forward browser input to SSH
	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			slog.Debug("Browser disconnected", "error", err)
			return
		}

		switch msgType {
		case websocket.BinaryMessage:
			// Intercept frontend latency measurement PING messages
			if len(data) == 6 && data[0] == 0x00 && data[5] == 0x00 &&
				string(data[1:5]) == "PING" {
				pongMsg := []byte{0x00, 'P', 'O', 'N', 'G', 0x00}
				wsMu.Lock()
				err := conn.WriteMessage(websocket.BinaryMessage, pongMsg)
				wsMu.Unlock()
				if err != nil {
					slog.Debug("Failed to send PONG", "error", err)
				}
				continue
			}

			switch classify(data) {
			case fileFrame:
				if fileHandler != nil { // no SFTP on this server
					fileHandler.HandleFrame(data)
				}
				continue
			case brokenFileFrame:
				slog.Warn("Dropping a malformed file frame", "bytes", len(data))
				continue
			}

			if err := bridge.Write(data); err != nil {
				slog.Error("SSH write failed", "error", err)
				return
			}

		case websocket.TextMessage:
			var cmd struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if err := json.Unmarshal(data, &cmd); err == nil && cmd.Type == "resize" {
				if err := bridge.Resize(cmd.Cols, cmd.Rows); err != nil {
					slog.Error("Resize failed", "error", err)
				}
			}
		}
	}
}

// serveBridge runs a direct or relay session on an established bridge
// connection until either side closes.
//
// Ordering matters here: the browser is told the shell is connected BEFORE
// the bridge starts reading PTY output. The frontend resets stale terminal
// modes (mouse tracking, alternate screen left by a dead htop/vim) when it
// sees that message, so no shell output may reach it earlier — previously
// the first bytes of the new shell's banner landed in the stale alternate
// screen and were wiped by the reset.
//
// Every write to the browser socket goes through one mutex. gorilla/websocket
// allows a single concurrent writer, and the old code wrote the connected
// notice unlocked while the bridge goroutine was already writing output,
// which could panic the whole local agent session.
func (s *Server) serveBridge(
	ctx context.Context,
	cancel context.CancelFunc,
	conn *websocket.Conn,
	mode string,
	remote net.Conn,
	channelID uint32,
	sessCfg *auth.SessionConfig,
	signedConfig string,
) {
	var wsMu sync.Mutex
	writeToBrowser := func(msgType int, data []byte) error {
		wsMu.Lock()
		defer wsMu.Unlock()
		return conn.WriteMessage(msgType, data)
	}

	if err := writeToBrowser(websocket.TextMessage, []byte(`{"status":"connected","mode":"`+mode+`"}`)); err != nil {
		slog.Debug("Failed to send connected notice", "error", err)
		remote.Close()
		return
	}

	show := func(text string) { _ = writeToBrowser(websocket.BinaryMessage, []byte(text)) }
	bridge := directpkg.NewBridge(remote, channelID,
		func(data []byte) {
			if err := writeToBrowser(websocket.BinaryMessage, data); err != nil {
				slog.Debug("Failed to send to browser", "error", err)
			}
		},
		func(shellExited bool) { endTerminal(conn, shellExited, show) },
	)
	defer bridge.Close()
	defer s.addTerminal(conn, show)()

	session.StartRevocationPoller(ctx, sessCfg.RevocationCheckURL, signedConfig, cancel)

	go func() {
		<-ctx.Done()
		bridge.Close()
		conn.Close()
	}()

	// Read loop — forward browser input to the bridge
	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			slog.Debug("Browser disconnected", "error", err)
			return
		}

		switch msgType {
		case websocket.BinaryMessage:
			// Frontend latency PING (\x00PING\x00): answer locally, never forward to the PTY
			if len(data) == 6 && data[0] == 0x00 && data[5] == 0x00 && string(data[1:5]) == "PING" {
				if err := writeToBrowser(websocket.BinaryMessage, []byte{0x00, 'P', 'O', 'N', 'G', 0x00}); err != nil {
					slog.Debug("Failed to send PONG", "error", err)
				}
				continue
			}

			switch classify(data) {
			case fileFrame: // goes to the server agent as-is
				if err := bridge.WriteRaw(data); err != nil {
					slog.Error("File frame write failed", "mode", mode, "error", err)
				}
				continue
			case brokenFileFrame:
				slog.Warn("Dropping a malformed file frame", "bytes", len(data))
				continue
			}

			if err := bridge.Write(data); err != nil {
				slog.Error("Bridge write failed", "mode", mode, "error", err)
				return
			}
		case websocket.TextMessage:
			var cmd struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if err := json.Unmarshal(data, &cmd); err == nil && cmd.Type == "resize" && cmd.Cols > 0 && cmd.Rows > 0 {
				if err := bridge.Resize(cmd.Cols, cmd.Rows); err != nil {
					slog.Error("Resize failed", "mode", mode, "error", err)
				}
			}
		}
	}
}

func sendError(conn *websocket.Conn, msg string) {
	errMsg, _ := json.Marshal(map[string]string{
		"status": "error",
		"error":  msg,
	})
	conn.WriteMessage(websocket.TextMessage, errMsg)
	conn.Close()
}
