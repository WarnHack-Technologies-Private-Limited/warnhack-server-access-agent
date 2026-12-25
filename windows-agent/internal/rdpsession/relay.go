package rdpsession

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/clipboard"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/input"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/media"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/mfenc"
)

// DataPlanePath is the relay route a data connection dials.
const DataPlanePath = "/ws/rdp/"

// Sides of a pairing. Not secrets — the side says which end of a pairing this is, and
// the token is what authorizes it — so a query parameter is the right carrier. The token
// is never in the URL.
const (
	SideAgent  = "agent"
	SideViewer = "viewer"
)

// Timings.
//
// handshakeTimeout matches the relay's own 5-second budget: HELLO must be the first
// frame and HELLO_ACK must come back within that window or the relay closes with
// handshake-timeout.
const (
	relayDialTimeout  = 10 * time.Second
	handshakeTimeout  = 5 * time.Second
	relayWriteTimeout = 10 * time.Second
)

// Encoder is the H.264 encoder the session drives.
//
// An interface, not *mfenc.Encoder directly, so the orchestration below can be tested on
// a machine with no Media Foundation. mfenc.Encoder satisfies it; the adapter in
// encoder.go adds ForceKeyframe.
type Encoder interface {
	Encode(nv12 []byte, pts time.Duration) ([]mfenc.Packet, error)
	Drain() ([]mfenc.Packet, error)
	ForceKeyframe() error
	Close() error
}

// Injector applies viewer input to the Windows desktop.
type Injector interface {
	Inject(events []input.Event, screen input.Screen) error
	CurrentScreen() input.Screen
	// SendSAS generates the secure attention sequence (Ctrl+Alt+Del). Injected input cannot
	// produce it, so this calls the Windows SendSAS API, which the agent may invoke only
	// because the capture helper runs as SYSTEM.
	SendSAS() error
}

// ErrKeyframeOnDemandUnavailable means the encoder cannot produce a keyframe on request.
//
// The Media Foundation encoder is configured with a maximum keyframe spacing rather than
// an on-demand control, so a REFRESH is satisfied by the next scheduled keyframe instead
// of within the 200 ms the protocol asks for. A viewer that has lost a frame recovers in
// up to one keyframe interval rather than immediately. Surfaced as a distinct error so
// the gap is visible in logs instead of looking like REFRESH being honoured.
var ErrKeyframeOnDemandUnavailable = errors.New("this encoder cannot produce a keyframe on demand")

// RelayConfig configures one desktop session.
type RelayConfig struct {
	SessionID string

	// RelayBaseURL is the base from the offer. The path and side are appended here: the
	// gateway passes its configured public URL through unmodified, so treating it as a
	// complete dial target produces a 404 that looks like a relay outage.
	RelayBaseURL string

	// RelayToken is single-use and side-bound. Presented in an Authorization header.
	RelayToken string

	// Stack yields captured frames. Not restartable: the first capture epoch uses it, and a
	// desktop switch or monitor change builds a fresh one via RebuildStack.
	Stack capture.Stack

	// RebuildStack builds a fresh capture stack for a new epoch, after the desktop switched or
	// the viewer picked another monitor. Nil keeps the single-stack behaviour: a desktop switch
	// then ends the session instead of following it (the in-process test path and anywhere a
	// rebuild makes no sense).
	RebuildStack func() (capture.Stack, error)

	// ReattachDesktop points the capturing thread at the desktop now receiving input, before a
	// rebuild. It is what lets a SYSTEM helper follow a UAC prompt or the lock screen onto the
	// secure desktop. Nil skips it; the rebuild then captures whatever desktop the thread is
	// already on.
	ReattachDesktop func() error

	// NewEncoder builds an encoder for the capture dimensions. A constructor rather than
	// an instance because the dimensions are not known until the stack has started.
	NewEncoder func(width, height, fps int) (Encoder, error)

	Injector Injector

	// Clipboard syncs text between the remote desktop and the viewer. Nil disables clipboard
	// sync entirely (tests, and any build without a desktop clipboard).
	Clipboard clipboard.Clipboard

	FPS int

	Log *slog.Logger

	// Dialer is a test seam.
	Dialer *websocket.Dialer
}

// Session drives one desktop session against the relay.
type Session struct {
	cfg RelayConfig
	log *slog.Logger

	// mu serialises writes. Gorilla allows one writer, and there are several sources:
	// the encode pump writing VIDEO, the read pump answering LATENCY_PROBE, and error
	// replies.
	mu   sync.Mutex
	conn *websocket.Conn

	// capabilitySent guards the "CAPABILITY once, before the first VIDEO" rule.
	capabilitySent bool

	// orderlyClose records that the relay ended the session deliberately.
	//
	// Needed because closing the connection races with whatever the encode pump is
	// writing: a SESSION_CONTROL arriving mid-write makes that write fail with "use of
	// closed network connection". Without this flag that error wins, and the most
	// ordinary event in the system — a user closing the browser tab — gets reported to
	// the control plane as a relay-failure the user then sees as an error.
	orderlyClose bool

	// keyframeGapLogged stops the unavailable-keyframe notice repeating per REFRESH.
	keyframeGapLogged bool

	// keyframeRequested is set by a REFRESH on the read pump and consumed by the encode pump,
	// which owns the encoder (Media Foundation is per-thread, so the force cannot be issued
	// from here).
	keyframeRequested bool

	// activeStack is the stack the current capture epoch is running. It starts as cfg.Stack and
	// is replaced on each rebuild, so Run's defer always closes the live one rather than a
	// stale handle.
	activeStack capture.Stack

	// desiredOutput is the monitor index the viewer has asked to capture. Changed by a
	// DISPLAY_SELECT on the read pump and read by the encode pump when it (re)starts a stack.
	desiredOutput int

	// rebuildCh wakes the encode pump when the viewer picks another monitor, so the running
	// epoch ends and the next captures the new output. Buffered and coalescing: several rapid
	// selections collapse into one rebuild.
	rebuildCh chan struct{}

	// inStats counts input events and SendInput time for the pipeline stats log line.
	inStats inputStats

	// clipboardSetSeq is the clipboard sequence number produced by the most recent SetText the
	// agent performed on the viewer's behalf. The watcher skips it so a paste from the viewer is
	// not immediately echoed back as a remote copy — a loop that would fight the two clipboards.
	clipboardSetSeq uint32

	// outputLeft, outputTop place the captured output on the virtual desktop, so viewer
	// pointer coordinates (relative to that output) can be injected in desktop space. Set
	// by the encode pump once capture has started; zero — the primary display — until then.
	outputLeft, outputTop int32

	framesSent    uint64
	framesDropped uint64
}

// NewSession validates a configuration and builds a session.
func NewSession(cfg RelayConfig) (*Session, error) {
	if cfg.SessionID == "" {
		return nil, errors.New("rdpsession: SessionID is required")
	}
	if strings.Contains(cfg.SessionID, "/") {
		// The relay takes the session id as a single path segment and rejects one
		// containing a slash. Catching it here names the problem.
		return nil, fmt.Errorf("rdpsession: SessionID %q contains a path separator", cfg.SessionID)
	}
	if cfg.RelayBaseURL == "" {
		return nil, errors.New("rdpsession: RelayBaseURL is required")
	}
	if cfg.RelayToken == "" {
		return nil, errors.New("rdpsession: RelayToken is required")
	}
	if cfg.Stack == nil {
		return nil, errors.New("rdpsession: Stack is required")
	}
	if cfg.NewEncoder == nil {
		return nil, errors.New("rdpsession: NewEncoder is required")
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	fps := cfg.FPS
	if fps <= 0 {
		fps = 30
	}
	cfg.FPS = fps

	return &Session{
		cfg:         cfg,
		log:         log,
		activeStack: cfg.Stack,
		rebuildCh:   make(chan struct{}, 1),
	}, nil
}

// BuildRelayURL composes the data-plane dial target.
//
// The relay parses the session id as the path segment after /ws/rdp/ and the side as a
// query parameter, so both must be present and the base must not already carry a path.
func BuildRelayURL(base, sessionID, side string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(base), "/")
	switch {
	case strings.HasPrefix(trimmed, "https://"):
		trimmed = "wss://" + strings.TrimPrefix(trimmed, "https://")
	case strings.HasPrefix(trimmed, "http://"):
		trimmed = "ws://" + strings.TrimPrefix(trimmed, "http://")
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("relay url %q: %w", base, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("relay url %q has no host", base)
	}
	u.Path = strings.TrimRight(u.Path, "/") + DataPlanePath + sessionID
	u.RawQuery = "side=" + side
	return u.String(), nil
}

// Run establishes the data connection and streams the desktop until ctx is cancelled or
// the relay closes the session.
func (s *Session) Run(ctx context.Context) error {
	// Registered first, before anything that can fail.
	//
	// The session owns the capture stack for its whole lifetime. This defer sat after
	// the dial at first, which still leaked it whenever the dial itself failed — the
	// return happened before the defer was ever registered. A leaked DXGI duplicator is
	// not a quiet leak: the next session's Start fails with ErrDuplicationBusy, so one
	// unreachable relay would break desktop access until the agent restarted. Close is
	// documented as idempotent, so overlapping with the caller's own cleanup on the
	// NewSession-failure path is safe.
	// Closes whichever stack the final epoch left active, not cfg.Stack: a session that followed
	// a desktop switch has replaced the original, and closing the stale handle would leak the
	// live duplicator — the next session's Start then fails with ErrDuplicationBusy.
	defer func() {
		s.mu.Lock()
		stack := s.activeStack
		s.mu.Unlock()
		if stack != nil {
			_ = stack.Close()
		}
	}()

	dialer := s.cfg.Dialer
	if dialer == nil {
		dialer = &websocket.Dialer{
			HandshakeTimeout: relayDialTimeout,
			// Video is already compressed; per-message deflate would burn CPU on the
			// host for no gain.
			EnableCompression: false,
		}
	}

	target, err := BuildRelayURL(s.cfg.RelayBaseURL, s.cfg.SessionID, SideAgent)
	if err != nil {
		return err
	}

	header := http.Header{}
	// Header, not a query parameter: the relay checks Authorization first and
	// deliberately never looks at the query string or path.
	header.Set("Authorization", "Bearer "+s.cfg.RelayToken)

	conn, resp, err := dialer.DialContext(ctx, target, header)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		// The URL is safe to log; the token is in a header and never appears in it.
		return fmt.Errorf("relay dial %s (status %d): %w", target, status, err)
	}
	defer func() { _ = conn.Close() }()

	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Cancellation must interrupt a blocked read, or the session would linger until a
	// deadline expired while the control plane believed it had ended.
	go func() {
		<-connCtx.Done()
		_ = conn.Close()
	}()

	if err := s.handshake(conn); err != nil {
		return err
	}
	s.log.Info("relay data connection established",
		"sessionId", s.cfg.SessionID, "url", target)

	// The encode pump owns the capture stack and the encoder; the read pump owns input
	// injection. Both end when connCtx is cancelled.
	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		if err := s.encodePump(connCtx); err != nil {
			errCh <- err
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		if err := s.readPump(connCtx, conn); err != nil {
			errCh <- err
		}
	}()

	// Clipboard watcher: mirrors a remote copy to the viewer. Optional — nil Clipboard means the
	// build has no desktop clipboard — and never an error source, so it is not in the WaitGroup
	// the session's outcome depends on. It ends with connCtx.
	if s.cfg.Clipboard != nil {
		go s.watchClipboard(connCtx)
	}

	wg.Wait()
	close(errCh)

	if ctx.Err() != nil {
		return nil
	}
	// An orderly close outranks whatever error the other pump reported, because that
	// error is almost always the connection closing underneath an in-flight write.
	s.mu.Lock()
	orderly := s.orderlyClose
	s.mu.Unlock()
	if orderly {
		return nil
	}

	// First error wins; the second is usually the connection closing as a consequence.
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

// handshake performs HELLO / HELLO_ACK.
//
// HELLO must be the very first frame on the connection: the relay treats anything else
// as handshake-not-first and closes. Both directions are bounded by the relay's
// five-second budget.
func (s *Session) handshake(conn *websocket.Conn) error {
	if err := conn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	if err := conn.WriteMessage(websocket.BinaryMessage,
		media.EncodeHello(media.SupportedVersions())); err != nil {
		return fmt.Errorf("send HELLO: %w", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	_, data, err := conn.ReadMessage()
	if err != nil {
		return fmt.Errorf("read HELLO_ACK: %w", err)
	}
	// Clear the handshake read deadline: a data connection is long-lived, and leaving a
	// five-second deadline in place would kill a healthy session on its first quiet
	// moment.
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}

	frame, err := media.Decode(data)
	if err != nil {
		return fmt.Errorf("decode HELLO_ACK: %w", err)
	}
	if frame.Type != media.TypeHelloAck {
		return fmt.Errorf("expected HELLO_ACK, got %s", media.TypeName(frame.Type))
	}
	selected, err := media.DecodeHelloAck(frame.Payload)
	if err != nil {
		return err
	}
	if selected != media.ProtocolVersion {
		return fmt.Errorf("relay selected protocol version %d, this agent speaks %d",
			selected, media.ProtocolVersion)
	}
	return nil
}

// write sends one frame under the write lock.
func (s *Session) write(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return errors.New("relay connection is not established")
	}
	if err := s.conn.SetWriteDeadline(time.Now().Add(relayWriteTimeout)); err != nil {
		return err
	}
	return s.conn.WriteMessage(websocket.BinaryMessage, raw)
}

// Stats reports what the session moved, for the closing status report.
func (s *Session) Stats() (sent, dropped uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.framesSent, s.framesDropped
}
