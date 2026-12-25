// Package control maintains the agent's outbound control connection to the backend
// gateway: the WebSocket dial, the heartbeat, reconnection, signature verification,
// dispatch of RDP_OFFER to a session handler, and file-manager channels (OPEN_CHANNEL of
// type "files" and the FILE_* frames on them).
//
// The connection is always agent-initiated and this package binds no
// listening socket. It carries signalling only — desktop pixels and
// input travel on a separate connection to the relay, so a 30 fps stream never
// shares this socket with control traffic.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/backoff"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
)

// Path is the gateway's agent endpoint.
const Path = "/ws/agent"

// Timings.
//
// heartbeatInterval is 30s from config, which
// deliberately differs from server-agent's 20s. readDeadline is three heartbeat
// intervals, matching the gateway's own 90s staleness timeout: the
// two sides agree on when a peer is dead instead of each guessing.
//
// heartbeatWriteDeadline is deliberately short. Successive heartbeats may be
// at most 35 seconds apart; with a 30 second ticker, a write allowed to
// block for 10 seconds could push a heartbeat past that ceiling. Five seconds keeps the
// worst case inside the window, and a heartbeat that cannot be written in five seconds
// means the connection is already gone.
const (
	dialTimeout            = 10 * time.Second
	heartbeatWriteDeadline = 5 * time.Second
	writeDeadline          = 10 * time.Second
	readDeadlineMultiple   = 3
)

// DefaultMetricsInterval matches server-agent's default. The gateway treats a report older
// than 30 seconds as stale, so this leaves room for several missed ticks.
const DefaultMetricsInterval = 5 * time.Second

// StatusReporter is the narrow view of the client a session handler needs: it reports
// progress and never touches the connection lifecycle.
type StatusReporter interface {
	SendRdpStatus(s gateway.RdpStatus) error
}

// OfferHandler runs a desktop session for one verified offer.
//
// Called on its own goroutine. It must return when ctx is cancelled, and it owns
// clearing offer.WindowsSecret — the control loop cannot, because it does not know when
// the session has finished with it.
type OfferHandler func(ctx context.Context, offer *gateway.RdpOffer, rep StatusReporter)

// FileService serves the file manager on channels the gateway opened. files.Handler
// satisfies it; declared here so this package does not depend on the files package.
type FileService interface {
	OpenChannel(id uint32, userID, userName string)
	IsOpen(id uint32) bool
	CloseChannel(id uint32)
	HandleFrame(f *gateway.Frame)
}

// fileQueueDepth bounds file frames waiting for the file worker. File frames are processed
// off the read loop so a slow operation (deleting a large folder, a slow disk) cannot stall
// heartbeats or an RDP_OFFER; when the queue is full the read loop waits, which pushes back
// on the gateway instead of buffering without limit.
const fileQueueDepth = 256

// How long a file operation that does not return, such as one on a network drive that has
// gone away, may hold up the connection. Without a limit it kept the agent offline for good:
// the read loop waited for room in the queue and a reconnect waited for the worker. Variables
// for the tests.
var (
	fileQueueWait = 20 * time.Second
	fileWorkerEnd = 5 * time.Second
)

// Config configures a Client.
type Config struct {
	GatewayURL string
	AgentID    string
	AgentToken string

	// SigningKey is the hex-encoded per-agent HMAC key from registration. When empty
	// the client still connects and heartbeats, but refuses every RDP_OFFER because it
	// cannot authenticate one. That is a deliberate trade: an operator sees a host that
	// is online and declining sessions, which is diagnosable, rather than a host that
	// disappeared.
	SigningKey string

	// AgentVersion is the version compiled into the running binary, reported on every
	// control connection.
	AgentVersion string

	OnOffer OfferHandler
	Log     *slog.Logger

	// OrgID and ServerID are the bindings from enrollment. An OPEN_CHANNEL naming a different
	// org or server is refused — the same agent-side check server-agent performs, so a
	// mis-routed or replayed command cannot open a channel on the wrong host.
	OrgID    string
	ServerID string

	// Capabilities are reported on every connection (X-Agent-Capabilities), so the backend
	// learns what the running binary supports after an update without a re-enrollment.
	Capabilities []string

	// NewFiles builds the file service, given the function it sends frames with. Nil means
	// this agent serves no file manager: OPEN_CHANNEL is refused with an explanation.
	NewFiles func(send func(raw []byte) error) FileService

	// Metrics returns one METRICS payload, or nil to skip a tick. Nil means this agent reports
	// no metrics and the Monitor page shows the host as online without figures.
	Metrics func() []byte

	// MetricsInterval overrides DefaultMetricsInterval. Tests set it low.
	MetricsInterval time.Duration

	// OnConnected, OnReconnecting and OnRejected report the control connection's state so the
	// local status tray can show whether the agent is reachable. All optional. OnRejected
	// fires when the gateway refuses the agent's token and refuses to renew it, which means
	// the agent must be enrolled again.
	OnConnected    func()
	OnReconnecting func()
	OnRejected     func()

	// RotateToken exchanges the agent token for a new one and SaveToken persists it. Without
	// RotateToken the agent stops working when the token it was enrolled with expires.
	RotateToken func(ctx context.Context, current string) (string, error)
	SaveToken   func(token string) error

	// HeartbeatInterval overrides the default. Tests set it low; production never sets
	// it, because the gateway relies on the value.
	HeartbeatInterval time.Duration

	// Dialer is a test seam. Nil means a default dialer.
	Dialer *websocket.Dialer
}

// Client owns the control connection.
type Client struct {
	cfg      Config
	log      *slog.Logger
	verifier *gateway.Verifier
	interval time.Duration
	dialer   *websocket.Dialer
	url      string

	// mu guards conn and serialises writes. Gorilla permits one concurrent writer, and
	// there are three sources: the heartbeat ticker, a session goroutine reporting
	// status, and the close path.
	mu   sync.Mutex
	conn *websocket.Conn

	metricsInterval time.Duration

	// tokenSince is when this process got cfg.AgentToken; zero for the token it started with.
	// Both are written only between connections or by the renewal loop, which ends with its
	// connection.
	tokenSince time.Time

	// files serves file channels; nil when Config.NewFiles is nil.
	files FileService
	// fileQ feeds the file worker for the current connection. Written by the connection
	// goroutine before its read loop starts and read only by that read loop.
	fileQ chan *gateway.Frame
}

var (
	// ErrNotConnected is returned when a status send happens between connections. It is
	// expected during a reconnect, not a fault.
	ErrNotConnected = errors.New("control connection is not established")

	// ErrOffersRefused means the client holds no signing key.
	ErrOffersRefused = errors.New("rdp offers are refused: no command signing key")
)

// New builds a Client.
func New(cfg Config) (*Client, error) {
	if cfg.GatewayURL == "" {
		return nil, errors.New("control: GatewayURL is required")
	}
	if cfg.AgentToken == "" {
		return nil, errors.New("control: AgentToken is required")
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	interval := cfg.HeartbeatInterval
	if interval <= 0 {
		interval = time.Duration(config.HeartbeatIntervalSec) * time.Second
	}
	dialer := cfg.Dialer
	if dialer == nil {
		dialer = &websocket.Dialer{
			HandshakeTimeout: dialTimeout,
			// Compression off: control payloads are small and already-compressed video
			// never crosses this socket, so it would cost CPU for nothing.
			EnableCompression: false,
		}
	}

	metricsInterval := cfg.MetricsInterval
	if metricsInterval <= 0 {
		metricsInterval = DefaultMetricsInterval
	}

	c := &Client{
		cfg:             cfg,
		log:             log,
		interval:        interval,
		dialer:          dialer,
		url:             BuildURL(cfg.GatewayURL),
		metricsInterval: metricsInterval,
	}
	if cfg.NewFiles != nil {
		c.files = cfg.NewFiles(c.send)
	}

	// A missing signing key is not fatal, but it must be loud: every session will be
	// refused, and without this line the symptom is a host that is online and never
	// opens a desktop.
	if cfg.SigningKey == "" {
		log.Error("no command signing key: every RDP_OFFER will be refused. " +
			"Re-run enrollment to obtain one")
	} else {
		v, err := gateway.NewVerifier(cfg.SigningKey)
		if err != nil {
			return nil, fmt.Errorf("control: %w", err)
		}
		c.verifier = v
	}
	return c, nil
}

// BuildURL turns a gateway base URL into the agent WebSocket endpoint.
//
// Exported so a test can assert the composition without dialling. The scheme rewrite
// matters: dialling https:// with a WebSocket dialer fails, and the base URL is
// configured as an https:// address because that is what the REST API uses.
func BuildURL(base string) string {
	u := strings.TrimRight(strings.TrimSpace(base), "/")
	switch {
	case strings.HasPrefix(u, "https://"):
		u = "wss://" + strings.TrimPrefix(u, "https://")
	case strings.HasPrefix(u, "http://"):
		u = "ws://" + strings.TrimPrefix(u, "http://")
	}
	return u + Path
}

// Run maintains the connection until ctx is cancelled.
//
// Returns nil on cancellation. That is the contract service.Runner expects: a nil
// return is an intentional stop the Windows SCM will not treat as a crash, so it does
// not fire recovery actions against a service an administrator asked to stop.
//
// One attempt is in flight at a time and there is no attempt limit.
func (c *Client) Run(ctx context.Context) error {
	attempt := 0
	var rejection rejectionState

	for {
		if ctx.Err() != nil {
			return nil
		}

		started := time.Now()
		err := c.connectAndServe(ctx)
		lasted := time.Since(started)

		if ctx.Err() != nil {
			return nil
		}

		// Reset the backoff only if the connection lasted long enough to have been
		// genuinely established. Resetting on a successful dial alone would turn a
		// gateway that accepts and immediately drops into a 1-second hot loop, which
		// is exactly the situation backoff exists to prevent.
		if lasted >= c.interval {
			attempt = 0
		}

		delay := backoff.Delay(attempt)
		report := c.cfg.OnReconnecting
		if errors.Is(err, errRejected) {
			var renewed bool
			if renewed, delay = c.handleRejection(ctx, &rejection, delay); renewed {
				attempt = 0
			}
			if rejection.refused > 0 {
				report = c.cfg.OnRejected
			}
		} else {
			rejection = rejectionState{}
		}

		c.log.Warn("control connection lost, reconnecting",
			"error", errText(err),
			"lastedSeconds", int(lasted.Seconds()),
			"attempt", attempt+1,
			"retryInSeconds", delay.Seconds(),
		)
		attempt++
		if report != nil {
			report()
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
}

// connectAndServe runs one connection to completion.
func (c *Client) connectAndServe(ctx context.Context) error {
	header := http.Header{}
	// The token goes in a header, never a query parameter: a URL is recorded by every
	// proxy and access log on the path.
	header.Set("Authorization", "Bearer "+c.cfg.AgentToken)
	header.Set("X-Agent-ID", c.cfg.AgentID)
	if c.cfg.AgentVersion != "" {
		// Report the compiled-in version on every control connection.
		header.Set("X-Agent-Version", c.cfg.AgentVersion)
	}
	if len(c.cfg.Capabilities) > 0 {
		header.Set("X-Agent-Capabilities", strings.Join(c.cfg.Capabilities, ","))
	}

	conn, resp, err := c.dialer.DialContext(ctx, c.url, header)
	if err != nil {
		// A 401 is worth naming: the token expired or was revoked, and Run renews it.
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("dial %s: %w", c.url, errRejected)
		}
		return fmt.Errorf("dial %s: %w", c.url, err)
	}

	c.setConn(conn)
	if c.cfg.OnConnected != nil {
		c.cfg.OnConnected()
	}
	defer func() {
		c.clearConn()
		_ = conn.Close()
	}()

	readDeadline := c.interval * readDeadlineMultiple
	_ = conn.SetReadDeadline(time.Now().Add(readDeadline))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(readDeadline))
	})

	c.log.Info("control connection established",
		"url", c.url,
		"agentId", c.cfg.AgentID,
		"heartbeatSeconds", int(c.interval.Seconds()),
		"offersVerified", c.verifier != nil,
	)

	// Cancelled when this connection ends, so the heartbeat goroutine and any session
	// started from it stop with the connection rather than outliving it.
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup

	// Close the socket when the context is cancelled.
	//
	// Without this, cancellation does not interrupt the blocked ReadMessage below and
	// the agent only notices a stop request when the read deadline expires — up to 90
	// seconds. service.StopTimeout is 10 seconds, so the SCM would kill the process
	// every time an administrator stopped the service, and a clean stop would be
	// indistinguishable from a crash.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-connCtx.Done()
		_ = conn.Close()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		c.heartbeatLoop(connCtx, conn)
	}()

	if c.cfg.RotateToken != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.renewLoop(connCtx)
		}()
	}

	if c.cfg.Metrics != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.metricsLoop(connCtx)
		}()
	}

	// File channels live and die with this connection: the gateway forgets them when the
	// socket drops, so every one is closed when the worker exits.
	var fileQ chan *gateway.Frame
	filesDone := make(chan struct{})
	if c.files != nil {
		fileQ = make(chan *gateway.Frame, fileQueueDepth)
		c.fileQ = fileQ
		go func() {
			defer close(filesDone)
			c.fileLoop(connCtx, fileQ)
		}()
	} else {
		close(filesDone)
	}

	err = c.readLoop(connCtx, conn)

	// The read loop is the only sender, and it has returned.
	if fileQ != nil {
		c.fileQ = nil
		close(fileQ)
	}
	cancel()
	// Closing here unblocks the heartbeat's pending write, if any, so wg.Wait cannot
	// stall for the write deadline.
	_ = conn.Close()
	wg.Wait()
	select {
	case <-filesDone:
	case <-time.After(fileWorkerEnd):
		c.log.Warn("a file operation does not return, reconnecting without it")
	}
	return err
}

// heartbeatLoop sends a WebSocket ping and an application HEARTBEAT frame on every
// tick.
//
// Both, because they prove different things. The ping exercises the transport and
// refreshes the read deadline via the pong. The HEARTBEAT frame is what the gateway
// records as agent liveness and what its 90-second window measures — a
// transport ping alone would keep the socket open while the gateway marked the agent
// offline.
func (c *Client) heartbeatLoop(ctx context.Context, conn *websocket.Conn) {
	// Send immediately so the gateway sees liveness at once rather than after the
	// first full interval, which matters against the 60-second budget
	// from boot to an established connection.
	if err := c.sendHeartbeat(conn); err != nil {
		c.log.Warn("initial heartbeat failed", "error", errText(err))
		return
	}

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.sendHeartbeat(conn); err != nil {
				// Returning ends the heartbeat; closing the connection is what makes
				// the read loop return so the whole connection is rebuilt. Without the
				// close, the read loop would sit until its deadline.
				c.log.Warn("heartbeat failed", "error", errText(err))
				_ = conn.Close()
				return
			}
		}
	}
}

// metricsLoop reports resource use on every tick, starting at once so the Monitor page fills in
// as soon as the agent connects rather than one interval later.
//
// Collection runs outside the write lock: listing processes takes milliseconds, and holding the
// lock that long would delay heartbeats and desktop-session status for nothing. A failed send
// is left to the heartbeat to diagnose; metrics are not worth tearing a connection down for.
func (c *Client) metricsLoop(ctx context.Context) {
	ticker := time.NewTicker(c.metricsInterval)
	defer ticker.Stop()
	for {
		if payload := c.cfg.Metrics(); len(payload) > 0 && ctx.Err() == nil {
			c.sendFrame(&gateway.Frame{Type: gateway.TypeMetrics, Payload: payload})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Client) sendHeartbeat(conn *websocket.Conn) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := conn.WriteControl(websocket.PingMessage, nil,
		time.Now().Add(heartbeatWriteDeadline)); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(heartbeatWriteDeadline)); err != nil {
		return err
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, gateway.EncodeHeartbeat()); err != nil {
		return fmt.Errorf("heartbeat frame: %w", err)
	}
	return nil
}

// readLoop consumes frames until the connection fails.
func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	readDeadline := c.interval * readDeadlineMultiple

	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}

		// Any inbound traffic proves the peer is alive, so refresh the deadline here as
		// well as in the pong handler. A gateway sending frames but no pongs would
		// otherwise time out mid-session.
		_ = conn.SetReadDeadline(time.Now().Add(readDeadline))

		if msgType != websocket.BinaryMessage {
			c.log.Debug("ignoring a non-binary message", "type", msgType)
			continue
		}
		c.handleMessage(ctx, data)
	}
}

// handleMessage authenticates and dispatches one inbound message.
func (c *Client) handleMessage(ctx context.Context, data []byte) {
	if len(data) == 0 {
		return
	}

	// Signed wrapper or bare frame?
	//
	// A signed wrapper begins with a 4-byte big-endian length that is bounded well
	// below 65536, so its first byte is always 0x00. No allocated frame type is 0x00.
	// That makes the first byte an unambiguous discriminator, and it is the same test
	// server-agent uses from the other direction.
	if data[0] == 0x00 {
		c.handleSignedMessage(ctx, data)
		return
	}

	frame, err := gateway.Decode(data)
	if err != nil {
		c.log.Warn("undecodable frame", "error", errText(err))
		return
	}

	// An unsigned RDP_OFFER is refused outright. The gateway signs every offer it
	// sends, so an unsigned one is either a bug or an attempt to skip verification,
	// and acting on it would defeat the point of signing.
	if frame.Type == gateway.TypeRDPOffer || frame.Type == gateway.TypeUpdateNow {
		c.log.Error("refusing an unsigned "+gateway.TypeName(frame.Type), "channel", frame.ChannelID)
		return
	}
	// Likewise OPEN_CHANNEL: it is what authorizes every file frame that follows on the
	// channel, and the gateway always signs it. An unsigned one would let anything able to
	// inject a frame grant itself file access as the signed-in Windows user.
	if frame.Type == gateway.TypeOpenChannel {
		c.log.Error("refusing an unsigned OPEN_CHANNEL", "channel", frame.ChannelID)
		c.sendError(frame.ChannelID, "channel open must be signed")
		return
	}
	c.handleFrame(ctx, frame)
}

func (c *Client) handleSignedMessage(ctx context.Context, data []byte) {
	if c.verifier == nil {
		c.log.Error("dropping a signed frame: no command signing key to verify it with")
		return
	}
	frame, err := c.verifier.VerifyAndDecode(data)
	if err != nil {
		// Deliberately does not parse the payload or report a status derived from it.
		// A frame that failed verification is unauthenticated input; deriving a session
		// id from it and sending a status about that session would let whoever produced
		// it steer the agent's reporting. The gateway's own pairing timeout produces
		// the correct user-visible outcome.
		c.log.Error("dropping a frame that failed signature verification", "error", errText(err))
		return
	}
	c.handleFrame(ctx, frame)
}

func (c *Client) handleFrame(ctx context.Context, frame *gateway.Frame) {
	switch frame.Type {
	case gateway.TypeHeartbeat:
		// The gateway records our heartbeats and sends none of its own at the
		// application level; if that changes, receiving one is already harmless.

	case gateway.TypeRDPOffer:
		c.dispatchOffer(ctx, frame)

	case gateway.TypeOpenChannel, gateway.TypeCloseChannel,
		gateway.TypeFileList, gateway.TypeFileDownload, gateway.TypeFileUpload, gateway.TypeFileOp:
		c.queueFileFrame(frame)

	case gateway.TypeUpdateNow:
		// Answered so that the admin page does not wait for a report that never comes.
		payload, _ := json.Marshal(map[string]string{
			"version": c.cfg.AgentVersion,
			"status":  "skipped",
			"message": "the Windows agent does not update itself yet; run the installer again",
		})
		c.sendFrame(&gateway.Frame{Type: gateway.TypeUpdateNow, Payload: payload})

	default:
		// Not a fault. This agent serves no PTY and no command execution, so
		// most of the protocol is not its business. Logging it by name turns a puzzling
		// silence into an obvious "the gateway thinks this is a Linux agent".
		c.log.Debug("ignoring a frame this agent does not handle",
			"type", gateway.TypeName(frame.Type))
	}
}

// queueFileFrame hands a channel or file frame to the file worker, in arrival order.
func (c *Client) queueFileFrame(frame *gateway.Frame) {
	if c.files == nil || c.fileQ == nil {
		if frame.Type == gateway.TypeOpenChannel {
			c.sendError(frame.ChannelID, "this Windows agent does not serve files")
		}
		return
	}
	select {
	case c.fileQ <- frame:
		return
	default:
	}
	select {
	case c.fileQ <- frame:
	case <-time.After(fileQueueWait):
		c.log.Warn("dropping a file frame: the disk does not keep up", "channel", frame.ChannelID)
		c.sendError(frame.ChannelID, "the disk on this computer is not responding")
	}
}

// fileLoop runs channel opens, closes and file operations one at a time, in order. Order
// matters: a listing must not be served before its channel's OPEN_CHANNEL, and an upload's
// last chunk must be written before the CLOSE_CHANNEL that follows it.
func (c *Client) fileLoop(ctx context.Context, q <-chan *gateway.Frame) {
	// Only the channels of this connection: when a stuck operation returns late, the next
	// connection may have opened its own.
	opened := map[uint32]bool{}
	defer func() {
		for id := range opened {
			c.files.CloseChannel(id)
		}
	}()
	for frame := range q {
		if ctx.Err() != nil {
			continue // connection is gone; drain without acting
		}
		switch frame.Type {
		case gateway.TypeOpenChannel:
			c.openFileChannel(frame)
			opened[frame.ChannelID] = true
		case gateway.TypeCloseChannel:
			c.files.CloseChannel(frame.ChannelID)
			delete(opened, frame.ChannelID)
		default:
			if !c.files.IsOpen(frame.ChannelID) {
				c.log.Warn("file frame on an unauthorized channel",
					"channel", frame.ChannelID, "type", gateway.TypeName(frame.Type))
				c.sendError(frame.ChannelID, "channel not authorized")
				continue
			}
			c.files.HandleFrame(frame)
		}
	}
}

// openRequest is the OPEN_CHANNEL payload, from backend tunnelManager.openChannel.
type openRequest struct {
	UserID      string `json:"userId"`
	UserName    string `json:"userName"`
	ServerID    string `json:"serverId"`
	OrgID       string `json:"orgId"`
	Permission  string `json:"permission"`
	ChannelType string `json:"channelType"`
}

// openFileChannel authorizes a signed OPEN_CHANNEL and opens a file channel, answering with
// ACK or with an ERROR that says why.
func (c *Client) openFileChannel(frame *gateway.Frame) {
	var req openRequest
	if err := json.Unmarshal(frame.Payload, &req); err != nil {
		c.sendError(frame.ChannelID, "invalid channel request")
		return
	}
	if err := c.authorizeOpen(req); err != nil {
		c.log.Warn("refusing OPEN_CHANNEL", "channel", frame.ChannelID, "userId", req.UserID,
			"channelType", req.ChannelType, "reason", err.Error())
		c.sendError(frame.ChannelID, err.Error())
		return
	}
	c.files.OpenChannel(frame.ChannelID, req.UserID, req.UserName)
	c.log.Info("file channel opened", "channel", frame.ChannelID, "userId", req.UserID)
	c.sendACK(frame.ChannelID)
}

func (c *Client) authorizeOpen(req openRequest) error {
	switch req.ChannelType {
	case "files":
	case "", "pty", "exec":
		// Named, not just refused: the backend shows this text, and "terminal channels are
		// not available" explains a Windows host far better than a timeout.
		return errors.New("terminal and command channels are not available on a Windows desktop agent")
	default:
		return fmt.Errorf("unknown channel type %q", req.ChannelType)
	}
	if req.UserID == "" {
		return errors.New("no user in channel request")
	}
	if c.cfg.OrgID != "" && req.OrgID != c.cfg.OrgID {
		return errors.New("channel request is for a different organization")
	}
	if c.cfg.ServerID != "" && req.ServerID != "" && req.ServerID != c.cfg.ServerID {
		return errors.New("channel request is for a different server")
	}
	if req.Permission != "connect" && req.Permission != "admin" {
		return fmt.Errorf("insufficient permission %q", req.Permission)
	}
	return nil
}

func (c *Client) sendACK(channelID uint32) {
	c.sendFrame(&gateway.Frame{Type: gateway.TypeACK, ChannelID: channelID})
}

func (c *Client) sendError(channelID uint32, msg string) {
	c.sendFrame(&gateway.Frame{Type: gateway.TypeError, ChannelID: channelID, Payload: []byte(msg)})
}

func (c *Client) sendFrame(f *gateway.Frame) {
	raw, err := gateway.Encode(f)
	if err != nil {
		c.log.Warn("could not encode a frame", "type", gateway.TypeName(f.Type), "error", err.Error())
		return
	}
	if err := c.send(raw); err != nil && !errors.Is(err, ErrNotConnected) {
		c.log.Debug("could not send a frame", "type", gateway.TypeName(f.Type), "error", err.Error())
	}
}

// send writes one encoded frame, serialised with every other writer on the connection.
func (c *Client) send(raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return ErrNotConnected
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		return err
	}
	return c.conn.WriteMessage(websocket.BinaryMessage, raw)
}

func (c *Client) dispatchOffer(ctx context.Context, frame *gateway.Frame) {
	offer, err := gateway.DecodeRdpOffer(frame.Payload)
	if err != nil {
		c.log.Error("unusable RDP_OFFER", "error", errText(err))
		return
	}
	// The payload buffer holds the Windows password as raw JSON bytes. The offer now
	// owns its own copy in mutable memory, so zero the buffer rather than leaving a
	// second copy for the garbage collector to move around.
	zero(frame.Payload)

	if c.cfg.OnOffer == nil {
		c.log.Error("received an RDP_OFFER with no session handler configured",
			"sessionId", offer.SessionID)
		offer.WindowsSecret.Clear()
		return
	}

	c.log.Info("accepted an RDP_OFFER",
		"sessionId", offer.SessionID,
		"qualityPreset", offer.QualityPreset,
		"expiresInSec", offer.ExpiresInSec,
		"hasCredential", len(offer.WindowsSecret) > 0,
	)

	// Own goroutine: a session runs for minutes, and the read loop must stay free to
	// process heartbeats and further offers meanwhile.
	go c.cfg.OnOffer(ctx, offer, c)
}

// SendRdpStatus reports session progress to the gateway.
//
// Unsigned, matching the gateway's expectation: signing is the gateway proving itself
// to the agent, and the agent has already proved itself with its bearer token during
// the upgrade.
func (c *Client) SendRdpStatus(s gateway.RdpStatus) error {
	raw, err := gateway.EncodeRdpStatus(s)
	if err != nil {
		return err
	}
	return c.send(raw)
}

func (c *Client) setConn(conn *websocket.Conn) {
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
}

func (c *Client) clearConn() {
	c.mu.Lock()
	c.conn = nil
	c.mu.Unlock()
}

// Connected reports whether a connection is currently established. For --status.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// errText renders an error for a log field without risking a nil dereference.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
