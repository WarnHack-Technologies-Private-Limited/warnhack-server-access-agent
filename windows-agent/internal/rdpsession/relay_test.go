package rdpsession

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/input"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/media"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/mfenc"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// ─── URL composition ───────────────────────────────────────────────────────────

// The offer carries a BASE url; the agent appends the path and side itself. Getting this
// wrong produces a 404 from the relay that reads like a relay outage, and it is a live
// bug in the frontend viewer, so it is worth pinning hard here.
func TestBuildRelayURL(t *testing.T) {
	tests := []struct {
		name    string
		base    string
		session string
		side    string
		want    string
	}{
		{"wss base", "wss://relay.example.com", "sess-1", SideAgent,
			"wss://relay.example.com/ws/rdp/sess-1?side=agent"},
		{"https is rewritten", "https://gateway.example.com", "s2", SideAgent,
			"wss://gateway.example.com/ws/rdp/s2?side=agent"},
		{"http is rewritten", "http://127.0.0.1:8443", "s3", SideAgent,
			"ws://127.0.0.1:8443/ws/rdp/s3?side=agent"},
		{"trailing slash", "wss://r.example/", "s4", SideAgent,
			"wss://r.example/ws/rdp/s4?side=agent"},
		{"viewer side", "wss://r.example", "s5", SideViewer,
			"wss://r.example/ws/rdp/s5?side=viewer"},
		{"surrounding space", "  wss://r.example  ", "s6", SideAgent,
			"wss://r.example/ws/rdp/s6?side=agent"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildRelayURL(tc.base, tc.session, tc.side)
			if err != nil {
				t.Fatalf("BuildRelayURL: %v", err)
			}
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// The relay rejects a session id containing a slash, because it takes the id as a single
// path segment. Catching it locally names the problem instead of yielding a 400.
func TestNewSessionRejectsASessionIDWithASlash(t *testing.T) {
	_, err := NewSession(RelayConfig{
		SessionID:    "a/b",
		RelayBaseURL: "wss://r",
		RelayToken:   "t",
		Stack:        &fakeStack{},
		NewEncoder:   fakeNewEncoder(nil),
	})
	if err == nil {
		t.Fatal("a session id containing a slash was accepted")
	}
	if !strings.Contains(err.Error(), "path separator") {
		t.Errorf("error = %v, want it to name the path separator", err)
	}
}

func TestNewSessionRequiresItsInputs(t *testing.T) {
	base := func() RelayConfig {
		return RelayConfig{
			SessionID: "s", RelayBaseURL: "wss://r", RelayToken: "t",
			Stack: &fakeStack{}, NewEncoder: fakeNewEncoder(nil),
		}
	}
	for name, mutate := range map[string]func(*RelayConfig){
		"no session id": func(c *RelayConfig) { c.SessionID = "" },
		"no relay url":  func(c *RelayConfig) { c.RelayBaseURL = "" },
		"no token":      func(c *RelayConfig) { c.RelayToken = "" },
		"no stack":      func(c *RelayConfig) { c.Stack = nil },
		"no encoder":    func(c *RelayConfig) { c.NewEncoder = nil },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			mutate(&cfg)
			if _, err := NewSession(cfg); err == nil {
				t.Error("NewSession accepted an incomplete config")
			}
		})
	}
}

func TestDataPlanePathAndSides(t *testing.T) {
	if DataPlanePath != "/ws/rdp/" {
		t.Errorf("DataPlanePath = %q, want /ws/rdp/", DataPlanePath)
	}
	if SideAgent != "agent" || SideViewer != "viewer" {
		t.Errorf("sides are %q/%q, want agent/viewer", SideAgent, SideViewer)
	}
}

// ─── Fakes ─────────────────────────────────────────────────────────────────────

type fakeStack struct {
	mu      sync.Mutex
	frames  chan capture.Frame
	err     error
	info    capture.Info
	started bool
	closed  bool
}

func newFakeStack(w, h int) *fakeStack {
	return &fakeStack{
		frames: make(chan capture.Frame, 8),
		info: capture.Info{
			Name: "fake", Width: w, Height: h, AcceleratedCapture: true,
		},
	}
}

func (f *fakeStack) Start(ctx context.Context, cfg capture.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = true
	if f.frames == nil {
		f.frames = make(chan capture.Frame, 8)
	}
	return nil
}
func (f *fakeStack) Frames() <-chan capture.Frame { return f.frames }
func (f *fakeStack) Err() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}
func (f *fakeStack) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}
func (f *fakeStack) Describe() capture.Info { return f.info }

func (f *fakeStack) push(seq uint64, w, h int) {
	stride := w * 4
	pixels := make([]byte, stride*h)
	for i := range pixels {
		pixels[i] = byte(i % 251)
	}
	f.frames <- capture.NewFrame(pixels, w, h, stride, time.Now(), seq, nil, func() {})
}

func (f *fakeStack) endWith(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
	close(f.frames)
}

type fakeEncoder struct {
	mu       sync.Mutex
	calls    int
	forced   int
	closed   bool
	encodeer error
}

func fakeNewEncoder(e *fakeEncoder) func(int, int, int) (Encoder, error) {
	return func(w, h, fps int) (Encoder, error) {
		if e == nil {
			e = &fakeEncoder{}
		}
		return e, nil
	}
}

func (f *fakeEncoder) Encode(nv12 []byte, pts time.Duration) ([]mfenc.Packet, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	err := f.encodeer
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// First packet is a keyframe, as a real encoder's first output is.
	return []mfenc.Packet{{Data: []byte{0x00, 0x00, 0x01, byte(n)}, Keyframe: n == 1}}, nil
}
func (f *fakeEncoder) Drain() ([]mfenc.Packet, error) { return nil, nil }
func (f *fakeEncoder) ForceKeyframe() error {
	f.mu.Lock()
	f.forced++
	f.mu.Unlock()
	return ErrKeyframeOnDemandUnavailable
}
func (f *fakeEncoder) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

type fakeInjector struct {
	mu       sync.Mutex
	events   []input.Event
	err      error
	sasCount int
}

func (f *fakeInjector) Inject(events []input.Event, screen input.Screen) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, events...)
	return f.err
}
func (f *fakeInjector) CurrentScreen() input.Screen {
	return input.Screen{Width: 1280, Height: 1024}
}
func (f *fakeInjector) SendSAS() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sasCount++
	return nil
}
func (f *fakeInjector) got() []input.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]input.Event(nil), f.events...)
}

// fakeRelay speaks the relay half of the data plane.
type fakeRelay struct {
	srv *httptest.Server

	mu         sync.Mutex
	authHeader string
	path       string
	side       string
	received   []*media.Frame
	conn       *websocket.Conn
	ready      chan struct{}
	ackVersion uint16
	skipAck    bool
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	r := &fakeRelay{ready: make(chan struct{}, 4), ackVersion: media.ProtocolVersion}
	r.srv = httptest.NewServer(http.HandlerFunc(r.handle))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRelay) handle(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.authHeader = req.Header.Get("Authorization")
	r.path = req.URL.Path
	r.side = req.URL.Query().Get("side")
	skip := r.skipAck
	ack := r.ackVersion
	r.mu.Unlock()

	up := websocket.Upgrader{}
	conn, err := up.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	r.mu.Lock()
	r.conn = conn
	r.mu.Unlock()

	// HELLO must be first. Decode it with this package's decoder so a layout regression
	// shows up here too.
	_, data, err := conn.ReadMessage()
	if err != nil {
		return
	}
	frame, err := media.Decode(data)
	if err != nil || frame.Type != media.TypeHello {
		_ = conn.Close()
		return
	}
	if _, err := media.DecodeHello(frame.Payload); err != nil {
		// A HELLO the relay cannot parse closes the connection, exactly as the real one
		// does with handshake-unreadable.
		_ = conn.Close()
		return
	}
	r.record(frame)

	if !skip {
		ackPayload := []byte{byte(ack >> 8), byte(ack)}
		if err := conn.WriteMessage(websocket.BinaryMessage,
			media.Encode(media.TypeHelloAck, media.StreamControl, ackPayload)); err != nil {
			return
		}
	}

	select {
	case r.ready <- struct{}{}:
	default:
	}

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if f, err := media.Decode(data); err == nil {
			r.record(f)
		}
	}
}

func (r *fakeRelay) record(f *media.Frame) {
	r.mu.Lock()
	r.received = append(r.received, f)
	r.mu.Unlock()
}

func (r *fakeRelay) send(t *testing.T, raw []byte) {
	t.Helper()
	r.mu.Lock()
	conn := r.conn
	r.mu.Unlock()
	if conn == nil {
		t.Fatal("relay has no connection")
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, raw); err != nil {
		t.Fatalf("relay write: %v", err)
	}
}

func (r *fakeRelay) waitReady(t *testing.T) {
	t.Helper()
	select {
	case <-r.ready:
	case <-time.After(3 * time.Second):
		t.Fatal("the relay never completed a handshake")
	}
}

// waitFor polls until pred sees what it wants.
func (r *fakeRelay) waitFor(t *testing.T, what string, pred func([]*media.Frame) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		snapshot := append([]*media.Frame(nil), r.received...)
		r.mu.Unlock()
		if pred(snapshot) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	var types []string
	for _, f := range r.received {
		types = append(types, media.TypeName(f.Type))
	}
	r.mu.Unlock()
	t.Fatalf("timed out waiting for %s; frames seen: %v", what, types)
}

func firstOfType(frames []*media.Frame, t byte) *media.Frame {
	for _, f := range frames {
		if f.Type == t {
			return f
		}
	}
	return nil
}

// startSession wires a session against the fake relay and runs it.
func startSession(t *testing.T, r *fakeRelay, stack capture.Stack, enc *fakeEncoder,
	inj Injector) (*Session, func()) {
	t.Helper()

	s, err := NewSession(RelayConfig{
		SessionID:    "sess-1",
		RelayBaseURL: r.srv.URL,
		RelayToken:   "relay-token",
		Stack:        stack,
		NewEncoder:   fakeNewEncoder(enc),
		Injector:     inj,
		FPS:          30,
		Log:          quiet(),
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	return s, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Run did not return after cancellation")
		}
	}
}

// ─── Handshake ─────────────────────────────────────────────────────────────────

// The token must be a header, and the URL must carry the session id and side.
func TestSessionDialsWithTheTokenInAHeader(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.authHeader != "Bearer relay-token" {
		t.Errorf("Authorization = %q", r.authHeader)
	}
	if r.path != "/ws/rdp/sess-1" {
		t.Errorf("path = %q, want /ws/rdp/sess-1", r.path)
	}
	if r.side != SideAgent {
		t.Errorf("side = %q, want agent", r.side)
	}
	if strings.Contains(r.path, "relay-token") {
		t.Error("the token appears in the URL path")
	}
}

// HELLO must be the very first frame: the relay treats anything else as
// handshake-not-first and closes.
func TestHelloIsTheFirstFrameSent(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.received) == 0 {
		t.Fatal("the relay received nothing")
	}
	if r.received[0].Type != media.TypeHello {
		t.Errorf("first frame was %s, want HELLO", media.TypeName(r.received[0].Type))
	}
}

// A relay selecting a version this agent does not speak must fail the session rather than
// stream a bitstream the viewer cannot interpret.
func TestAVersionMismatchFailsTheSession(t *testing.T) {
	r := newFakeRelay(t)
	r.mu.Lock()
	r.ackVersion = 99
	r.mu.Unlock()

	s, err := NewSession(RelayConfig{
		SessionID: "sess-1", RelayBaseURL: r.srv.URL, RelayToken: "t",
		Stack: newFakeStack(4, 4), NewEncoder: fakeNewEncoder(nil), Log: quiet(),
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	runErr := s.Run(context.Background())
	if runErr == nil {
		t.Fatal("Run succeeded against a relay that selected version 99")
	}
	if !strings.Contains(runErr.Error(), "99") {
		t.Errorf("error = %v, want it to name the selected version", runErr)
	}
}

// ─── CAPABILITY before VIDEO ───────────────────────────────────────────────────

// The protocol requires CAPABILITY once, before the first VIDEO frame, so the viewer can
// configure its decoder before any bitstream arrives.
func TestCapabilityIsSentOnceBeforeTheFirstVideo(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	stack.push(1, 4, 4)
	stack.push(2, 4, 4)

	r.waitFor(t, "two VIDEO frames", func(f []*media.Frame) bool {
		n := 0
		for _, fr := range f {
			if fr.Type == media.TypeVideo {
				n++
			}
		}
		return n >= 2
	})

	r.mu.Lock()
	defer r.mu.Unlock()

	capIdx, firstVideoIdx, capCount := -1, -1, 0
	for i, f := range r.received {
		switch f.Type {
		case media.TypeCapability:
			capCount++
			if capIdx < 0 {
				capIdx = i
			}
		case media.TypeVideo:
			if firstVideoIdx < 0 {
				firstVideoIdx = i
			}
		}
	}

	if capIdx < 0 {
		t.Fatal("no CAPABILITY frame was sent")
	}
	if capCount != 1 {
		t.Errorf("CAPABILITY sent %d times, want exactly once", capCount)
	}
	if firstVideoIdx < 0 {
		t.Fatal("no VIDEO frame was sent")
	}
	if capIdx > firstVideoIdx {
		t.Error("CAPABILITY was sent after the first VIDEO frame")
	}

	cap, err := media.DecodeCapability(r.received[capIdx].Payload)
	if err != nil {
		t.Fatalf("DecodeCapability: %v", err)
	}
	if cap.Width != 4 || cap.Height != 4 {
		t.Errorf("capability reported %dx%d, want 4x4", cap.Width, cap.Height)
	}
	if cap.TargetFPS != 30 {
		t.Errorf("targetFps = %d, want 30", cap.TargetFPS)
	}
}

// The capture timestamp must survive into the VIDEO frame: it is what lets the viewer
// measure end-to-end latency.
func TestVideoCarriesTheCaptureTimestampAndKeyframeFlag(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	before := time.Now()
	stack.push(1, 4, 4)

	r.waitFor(t, "a VIDEO frame", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeVideo) != nil
	})

	r.mu.Lock()
	frame := firstOfType(r.received, media.TypeVideo)
	r.mu.Unlock()

	v, err := media.DecodeVideo(frame.Payload)
	if err != nil {
		t.Fatalf("DecodeVideo: %v", err)
	}
	if !v.Keyframe {
		t.Error("the first VIDEO frame is not flagged as a keyframe")
	}
	if v.Width != 4 || v.Height != 4 {
		t.Errorf("VIDEO reports %dx%d, want 4x4", v.Width, v.Height)
	}
	if v.CapturedAt.Before(before.Add(-time.Second)) || v.CapturedAt.After(time.Now().Add(time.Second)) {
		t.Errorf("captureTs = %v, which is not close to the capture time", v.CapturedAt)
	}
}

// Odd capture dimensions must round DOWN. Rounding up would read a row past the end of
// the captured frame.
func TestOddCaptureDimensionsRoundDown(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(5, 5)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	r.waitFor(t, "CAPABILITY", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeCapability) != nil
	})

	r.mu.Lock()
	frame := firstOfType(r.received, media.TypeCapability)
	r.mu.Unlock()

	cap, err := media.DecodeCapability(frame.Payload)
	if err != nil {
		t.Fatalf("DecodeCapability: %v", err)
	}
	if cap.Width != 4 || cap.Height != 4 {
		t.Errorf("5x5 capture encoded as %dx%d, want 4x4 (rounded down)", cap.Width, cap.Height)
	}
}

// ─── Inbound frames ────────────────────────────────────────────────────────────

func TestInputIsInjected(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	inj := &fakeInjector{}
	_, stop := startSession(t, r, stack, &fakeEncoder{}, inj)
	defer stop()
	r.waitReady(t)

	// A key-down for VK 0x41 ('A'), laid out per the protocol document:
	// [eventType:1][eventTsUnixMicros:8 BE][virtualKey:2 BE][down:1]
	ts := uint64(time.Now().UnixMicro())
	payload := []byte{media.InputKey}
	for i := 7; i >= 0; i-- {
		payload = append(payload, byte(ts>>(8*i)))
	}
	payload = append(payload, 0x00, 0x41, 0x01)
	r.send(t, media.Encode(media.TypeInput, media.StreamControl, payload))

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if events := inj.got(); len(events) > 0 {
			ev := events[0]
			if ev.Type != input.EventKey {
				t.Errorf("event type = %d, want key", ev.Type)
			}
			if ev.VirtualKey != 0x41 {
				t.Errorf("virtualKey = 0x%02x, want 0x41", ev.VirtualKey)
			}
			if !ev.Down {
				t.Error("down = false, want true")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no input was injected")
}

// An injection failure tells the viewer but must not end the session: a rejected
// keystroke is not a reason to drop a desktop.
func TestAnInjectionFailureDoesNotEndTheSession(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	inj := &fakeInjector{err: errors.New("nope")}
	_, stop := startSession(t, r, stack, &fakeEncoder{}, inj)
	defer stop()
	r.waitReady(t)

	ts := make([]byte, 8)
	payload := append([]byte{media.InputMotion}, ts...)
	payload = append(payload, 0x00, 0x10, 0x00, 0x20)
	r.send(t, media.Encode(media.TypeInput, media.StreamControl, payload))

	r.waitFor(t, "an input-injection-failure ERROR", func(f []*media.Frame) bool {
		for _, fr := range f {
			if fr.Type == media.TypeError {
				if cat, _, err := media.DecodeError(fr.Payload); err == nil &&
					cat == media.ErrCategoryInputInjectionFailed {
					return true
				}
			}
		}
		return false
	})

	// The session is still alive: a new frame still gets encoded and sent.
	stack.push(1, 4, 4)
	r.waitFor(t, "a VIDEO frame after the injection failure", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeVideo) != nil
	})
}

// LATENCY_ACK must carry four values so the viewer can separate host processing delay
// from network round-trip time.
func TestLatencyProbeIsAnsweredWithFourTimestamps(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	// [nonce:8][viewerSendTs:8 BE]
	probe := []byte{0, 0, 0, 0, 0, 0, 0, 0x2A, 0, 0, 0, 0, 0, 0, 0x01, 0x00}
	r.send(t, media.Encode(media.TypeLatencyProbe, media.StreamControl, probe))

	r.waitFor(t, "a LATENCY_ACK", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeLatencyAck) != nil
	})

	r.mu.Lock()
	ack := firstOfType(r.received, media.TypeLatencyAck)
	r.mu.Unlock()

	if len(ack.Payload) != 32 {
		t.Errorf("LATENCY_ACK payload is %d bytes, want 32 (four 8-byte values)", len(ack.Payload))
	}
	// The nonce must be echoed unchanged, or the viewer cannot match the reply.
	if ack.Payload[7] != 0x2A {
		t.Errorf("echoed nonce byte = 0x%02x, want 0x2A", ack.Payload[7])
	}
}

// An unknown type inside the band: discard, stay open, name the value. Closing would let
// one unrecognised frame from a viewer drop the desktop.
func TestUnknownInBandFrameIsAnsweredAndTheSessionStaysOpen(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	// CURSOR (0x2E) is an agent→viewer frame. A viewer sending it to the agent is unexpected,
	// so it takes the default path: discarded, session stays open, ERROR names the value.
	r.send(t, media.Encode(media.TypeCursor, media.StreamControl, []byte{0x01}))

	r.waitFor(t, "an unknown-frame-type ERROR naming 0x2e", func(f []*media.Frame) bool {
		for _, fr := range f {
			if fr.Type != media.TypeError {
				continue
			}
			cat, detail, err := media.DecodeError(fr.Payload)
			if err == nil && cat == media.ErrCategoryUnknownFrameType &&
				strings.Contains(detail, "2e") {
				return true
			}
		}
		return false
	})

	stack.push(1, 4, 4)
	r.waitFor(t, "a VIDEO frame after the unknown frame", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeVideo) != nil
	})
}

// SESSION_CONTROL is how the relay ends a session, including on a mid-stream
// authorization revocation. The agent must stop rather than keep encoding.
func TestSessionControlEndsTheSessionCleanly(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)

	s, err := NewSession(RelayConfig{
		SessionID: "sess-1", RelayBaseURL: r.srv.URL, RelayToken: "t",
		Stack: stack, NewEncoder: fakeNewEncoder(nil),
		Injector: &fakeInjector{}, Log: quiet(),
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()
	r.waitReady(t)

	// [reason:1][detail UTF-8]
	r.send(t, media.Encode(media.TypeSessionControl, media.StreamControl,
		append([]byte{0x02}, []byte("authorization-revocation")...)))

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil after a SESSION_CONTROL close", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session did not end after SESSION_CONTROL")
	}
}

// REFRESH cannot be honoured by this encoder, but it must not break the session either.
func TestRefreshIsToleratedEvenThoughKeyframesCannotBeForced(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	r.send(t, media.Encode(media.TypeRefresh, media.StreamControl, nil))
	r.send(t, media.Encode(media.TypeRefresh, media.StreamControl, nil))

	stack.push(1, 4, 4)
	r.waitFor(t, "a VIDEO frame after REFRESH", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeVideo) != nil
	})
}

// The adapter must report the gap rather than pretend REFRESH was honoured.
func TestMediaFoundationEncoderReportsNoKeyframeOnDemand(t *testing.T) {
	e := &fakeEncoder{}
	if err := e.ForceKeyframe(); !errors.Is(err, ErrKeyframeOnDemandUnavailable) {
		t.Errorf("ForceKeyframe = %v, want ErrKeyframeOnDemandUnavailable", err)
	}
}

// A recognised frame the session has nothing to do with — CLIPBOARD when no clipboard is wired,
// QUALITY_SET (not supported yet) — is accepted silently, never answered with unknown-frame-type, which
// would tell the viewer the agent does not know the frame at all.
func TestFutureFramesAreIgnoredNotRejected(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	r.send(t, media.Encode(media.TypeClipboard, media.StreamControl, []byte("text")))
	r.send(t, media.Encode(media.TypeQualitySet, media.StreamControl, []byte("sharp")))

	stack.push(1, 4, 4)
	r.waitFor(t, "a VIDEO frame", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeVideo) != nil
	})

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.received {
		if f.Type != media.TypeError {
			continue
		}
		if cat, _, err := media.DecodeError(f.Payload); err == nil &&
			cat == media.ErrCategoryUnknownFrameType {
			t.Error("a frame for later was answered with unknown-frame-type")
		}
	}
}

// ─── Capture lifecycle ─────────────────────────────────────────────────────────

// Dropped frames are counted, not treated as errors: shedding video under load is the
// correct behaviour, and the count is what makes it visible.
func TestSequenceGapsAreCountedAsDroppedFrames(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	s, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	defer stop()
	r.waitReady(t)

	stack.push(1, 4, 4)
	stack.push(5, 4, 4) // sequences 2, 3, 4 never arrived

	r.waitFor(t, "two VIDEO frames", func(f []*media.Frame) bool {
		n := 0
		for _, fr := range f {
			if fr.Type == media.TypeVideo {
				n++
			}
		}
		return n >= 2
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sent, dropped := s.Stats(); sent >= 2 && dropped == 3 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	sent, dropped := s.Stats()
	t.Errorf("stats: sent=%d dropped=%d, want sent>=2 dropped=3", sent, dropped)
}

// A desktop switch is not a capture fault to report as such — the desktop moved, which a
// UAC prompt or lock screen does routinely.
func TestADesktopSwitchEndsTheSessionWithThatError(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)

	s, err := NewSession(RelayConfig{
		SessionID: "sess-1", RelayBaseURL: r.srv.URL, RelayToken: "t",
		Stack: stack, NewEncoder: fakeNewEncoder(nil),
		Injector: &fakeInjector{}, Log: quiet(),
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()
	r.waitReady(t)

	stack.endWith(capture.ErrDesktopSwitched)

	select {
	case err := <-done:
		if !errors.Is(err, capture.ErrDesktopSwitched) {
			t.Errorf("Run = %v, want ErrDesktopSwitched", err)
		}
		if got := categorise(capture.ErrDesktopSwitched); got != "capture-failure" {
			t.Errorf("categorise = %q, want capture-failure", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session did not end after a desktop switch")
	}
}

// An orderly close must outrank an in-flight write failure.
//
// Closing the connection races with whatever the encode pump is writing, so a
// SESSION_CONTROL arriving mid-write makes that write fail with "use of closed network
// connection". If that error won, the most ordinary event in the system — a user closing
// the browser tab, which the relay reports as user-disconnect — would be reported to the
// control plane as a relay-failure and shown to the user as an error. Found as a flake
// under `go test -count=15`.
func TestAnOrderlyCloseBeatsAnInFlightWriteError(t *testing.T) {
	for i := 0; i < 25; i++ {
		r := newFakeRelay(t)
		stack := newFakeStack(4, 4)

		s, err := NewSession(RelayConfig{
			SessionID: "sess-1", RelayBaseURL: r.srv.URL, RelayToken: "t",
			Stack: stack, NewEncoder: fakeNewEncoder(nil),
			Injector: &fakeInjector{}, Log: quiet(),
		})
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}

		done := make(chan error, 1)
		go func() { done <- s.Run(context.Background()) }()
		r.waitReady(t)

		// Push frames so the encode pump is actively writing, then close underneath it.
		for seq := uint64(1); seq <= 4; seq++ {
			stack.push(seq, 4, 4)
		}
		r.send(t, media.Encode(media.TypeSessionControl, media.StreamControl,
			append([]byte{0x01}, []byte("user-disconnect")...)))

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("iteration %d: Run = %v, want nil for an orderly close", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("iteration %d: the session did not end", i)
		}
	}
}

// The handler must translate that into "ended", not "failed" — this is what the user
// actually sees.
func TestHandlerReportsEndedNotFailedForAnOrderlyClose(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)

	rep := &recordingReporter{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Handle(context.Background(), &gateway.RdpOffer{
			SessionID:  "s-1",
			RelayToken: "t",
			RelayURL:   r.srv.URL,
		}, rep, HandlerDeps{
			NewStack:   func() (capture.Stack, error) { return stack, nil },
			NewEncoder: fakeNewEncoder(nil),
			Injector:   &fakeInjector{},
			Log:        quiet(),
		})
	}()

	r.waitReady(t)
	stack.push(1, 4, 4)
	r.send(t, media.Encode(media.TypeSessionControl, media.StreamControl,
		append([]byte{0x01}, []byte("user-disconnect")...)))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return")
	}

	statuses := rep.all()
	last := statuses[len(statuses)-1]
	if last.State != gateway.StateEnded {
		t.Errorf("final state = %q (category %q), want %q — a user closing the tab is not a failure",
			last.State, last.Category, gateway.StateEnded)
	}
}

// Cancelling must stop the session promptly, and must close the capture stack — leaving
// the DXGI duplicator open would make the next session fail with ErrDuplicationBusy.
func TestCancellationClosesTheCaptureStack(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	_, stop := startSession(t, r, stack, &fakeEncoder{}, &fakeInjector{})
	r.waitReady(t)

	stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stack.mu.Lock()
		closed := stack.closed
		stack.mu.Unlock()
		if closed {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the capture stack was not closed when the session ended")
}

// The stack must be closed on paths that fail BEFORE the encode pump starts, too.
//
// This is where the ownership bug lived: encodePump held the `defer stack.Close()`, so a
// refused dial, a failed handshake or a version mismatch left the duplicator open. The
// symptom is nasty and delayed — the failed session looks like a one-off, and then every
// subsequent session fails with ErrDuplicationBusy until the agent restarts. It showed up
// first as a flake in the test above, because cancelling during the handshake takes
// exactly this path.
func TestTheCaptureStackIsClosedWhenTheSessionFailsBeforeStreaming(t *testing.T) {
	t.Run("refused dial", func(t *testing.T) {
		stack := newFakeStack(4, 4)
		s, err := NewSession(RelayConfig{
			SessionID: "s", RelayBaseURL: "ws://127.0.0.1:1", RelayToken: "t",
			Stack: stack, NewEncoder: fakeNewEncoder(nil), Log: quiet(),
		})
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		if err := s.Run(context.Background()); err == nil {
			t.Fatal("Run succeeded against a refused port")
		}

		stack.mu.Lock()
		defer stack.mu.Unlock()
		if !stack.closed {
			t.Error("the capture stack was left open after a refused dial")
		}
	})

	t.Run("version mismatch during handshake", func(t *testing.T) {
		r := newFakeRelay(t)
		r.mu.Lock()
		r.ackVersion = 99
		r.mu.Unlock()

		stack := newFakeStack(4, 4)
		s, err := NewSession(RelayConfig{
			SessionID: "s", RelayBaseURL: r.srv.URL, RelayToken: "t",
			Stack: stack, NewEncoder: fakeNewEncoder(nil), Log: quiet(),
		})
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		if err := s.Run(context.Background()); err == nil {
			t.Fatal("Run succeeded despite a version mismatch")
		}

		stack.mu.Lock()
		defer stack.mu.Unlock()
		if !stack.closed {
			t.Error("the capture stack was left open after a failed handshake")
		}
	})

	t.Run("relay never sends HELLO_ACK", func(t *testing.T) {
		r := newFakeRelay(t)
		r.mu.Lock()
		r.skipAck = true
		r.mu.Unlock()

		stack := newFakeStack(4, 4)
		s, err := NewSession(RelayConfig{
			SessionID: "s", RelayBaseURL: r.srv.URL, RelayToken: "t",
			Stack: stack, NewEncoder: fakeNewEncoder(nil), Log: quiet(),
		})
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		// The handshake read deadline is 5s, so this returns on its own.
		if err := s.Run(context.Background()); err == nil {
			t.Fatal("Run succeeded with no HELLO_ACK")
		}

		stack.mu.Lock()
		defer stack.mu.Unlock()
		if !stack.closed {
			t.Error("the capture stack was left open after a handshake timeout")
		}
	})
}

// ─── Handler: credential lifetime ──────────────────────────────────────────────

type recordingReporter struct {
	mu       sync.Mutex
	statuses []gateway.RdpStatus
}

func (r *recordingReporter) SendRdpStatus(s gateway.RdpStatus) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statuses = append(r.statuses, s)
	return nil
}
func (r *recordingReporter) all() []gateway.RdpStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]gateway.RdpStatus(nil), r.statuses...)
}

// The secret must be zeroed even when the
// session fails before it ever connects.
func TestHandlerClearsTheCredentialEvenWhenTheSessionFails(t *testing.T) {
	secret := []byte("hunter2")
	offer := &gateway.RdpOffer{
		SessionID:       "s-1",
		RelayToken:      "t",
		RelayURL:        "ws://127.0.0.1:1", // refuses immediately
		WindowsUsername: "Administrator",
		WindowsSecret:   secret,
	}
	rep := &recordingReporter{}

	Handle(context.Background(), offer, rep, HandlerDeps{
		NewStack:   func() (capture.Stack, error) { return newFakeStack(4, 4), nil },
		NewEncoder: fakeNewEncoder(nil),
		Injector:   &fakeInjector{},
		Log:        quiet(),
	})

	// The same backing array the offer carried must now be zeroes.
	for i, b := range secret {
		if b != 0 {
			t.Fatalf("secret byte %d is 0x%02x after the session ended, want 0", i, b)
		}
	}
	// And the offer must not still reference it.
	if offer.WindowsSecret != nil {
		t.Error("the offer still holds a reference to the secret")
	}
}

// The handler must report joining first and then a terminal state, so the control plane
// fails fast instead of waiting out the pairing timeout.
func TestHandlerReportsJoiningThenATerminalState(t *testing.T) {
	rep := &recordingReporter{}
	Handle(context.Background(), &gateway.RdpOffer{
		SessionID: "s-1", RelayToken: "t", RelayURL: "ws://127.0.0.1:1",
	}, rep, HandlerDeps{
		NewStack:   func() (capture.Stack, error) { return newFakeStack(4, 4), nil },
		NewEncoder: fakeNewEncoder(nil),
		Log:        quiet(),
	})

	statuses := rep.all()
	if len(statuses) < 2 {
		t.Fatalf("got %d statuses, want at least joining and a terminal state", len(statuses))
	}
	if statuses[0].State != gateway.StateJoining {
		t.Errorf("first status = %q, want joining", statuses[0].State)
	}
	last := statuses[len(statuses)-1]
	if last.State != gateway.StateFailed {
		t.Errorf("last status = %q, want failed", last.State)
	}
	if last.Category == "" {
		t.Error("a failed status carries no category")
	}
	for _, s := range statuses {
		if s.SessionID != "s-1" {
			t.Errorf("status carries sessionId %q, want s-1", s.SessionID)
		}
	}
}

// A host with no usable capture stack is the documented unavailable case, reported as
// capture-failure rather than crashing.
func TestHandlerReportsCaptureFailureWhenNoStackIsAvailable(t *testing.T) {
	rep := &recordingReporter{}
	Handle(context.Background(), &gateway.RdpOffer{
		SessionID: "s-1", RelayToken: "t", RelayURL: "wss://r",
	}, rep, HandlerDeps{
		NewStack: func() (capture.Stack, error) {
			return nil, capture.ErrNoDisplaySurface
		},
		NewEncoder: fakeNewEncoder(nil),
		Log:        quiet(),
	})

	statuses := rep.all()
	last := statuses[len(statuses)-1]
	if last.State != gateway.StateFailed || last.Category != "capture-failure" {
		t.Errorf("last status = %+v, want failed/capture-failure", last)
	}
}

// An offer with no credential is legitimate and must not be treated as an error.
func TestHandlerAcceptsAnOfferWithNoCredential(t *testing.T) {
	rep := &recordingReporter{}
	Handle(context.Background(), &gateway.RdpOffer{
		SessionID: "s-1", RelayToken: "t", RelayURL: "ws://127.0.0.1:1",
	}, rep, HandlerDeps{
		NewStack:   func() (capture.Stack, error) { return newFakeStack(4, 4), nil },
		NewEncoder: fakeNewEncoder(nil),
		Log:        quiet(),
	})

	if len(rep.all()) < 2 {
		t.Error("no terminal status was reported for a credential-free offer")
	}
}

func TestCategoriseMapsOntoTheSharedCategorySet(t *testing.T) {
	// The closed set the web app and the gateway know.
	valid := map[string]bool{
		"user-disconnect": true, "expiry": true, "authorization-revocation": true,
		"administrator-termination": true, "agent-disconnect": true, "relay-failure": true,
		"pairing-timeout": true, "capture-failure": true, "logon-failure": true,
		"congestion": true, "revalidation-unavailable": true,
	}
	for _, err := range []error{
		capture.ErrDesktopSwitched, capture.ErrWrongDesktop, capture.ErrNoDisplaySurface,
		capture.ErrDuplicationBusy, capture.ErrUnsupported, errors.New("some relay problem"),
	} {
		got := categorise(err)
		if !valid[got] {
			t.Errorf("categorise(%v) = %q, which is not in RdpTerminationCategory", err, got)
		}
	}
}

// Ctrl+Alt+Del is not injectable; the agent must call SendSAS instead when it receives an
// InputSAS event.
func TestSASInputCallsSendSAS(t *testing.T) {
	r := newFakeRelay(t)
	stack := newFakeStack(4, 4)
	inj := &fakeInjector{}
	_, stop := startSession(t, r, stack, &fakeEncoder{}, inj)
	defer stop()
	r.waitReady(t)

	// INPUT header (type + 8-byte timestamp), event type SAS, no body.
	payload := make([]byte, 9)
	payload[0] = media.InputSAS
	r.send(t, media.Encode(media.TypeInput, media.StreamControl, payload))

	deadline := time.After(2 * time.Second)
	for {
		inj.mu.Lock()
		n := inj.sasCount
		inj.mu.Unlock()
		if n == 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("SendSAS called %d times, want 1", n)
		case <-time.After(10 * time.Millisecond):
		}
	}
	// And no input events were injected for a SAS.
	if got := inj.got(); len(got) != 0 {
		t.Fatalf("SAS injected %d input events, want 0", len(got))
	}
}

// DISPLAY_SELECT makes the session rebuild its capture on the chosen monitor, which shows up as a
// fresh CAPABILITY for the new stream.
func TestDisplaySelectRebuildsCaptureOnTheNewMonitor(t *testing.T) {
	r := newFakeRelay(t)
	first := newFakeStack(4, 4)
	second := newFakeStack(8, 8)
	var built int32

	s, err := NewSession(RelayConfig{
		SessionID:    "sess-1",
		RelayBaseURL: r.srv.URL,
		RelayToken:   "t",
		Stack:        first,
		NewEncoder:   fakeNewEncoder(&fakeEncoder{}),
		Injector:     &fakeInjector{},
		FPS:          30,
		Log:          quiet(),
		RebuildStack: func() (capture.Stack, error) {
			atomic.AddInt32(&built, 1)
			return second, nil
		},
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() { cancel(); <-done }()

	r.waitReady(t)
	first.push(1, 4, 4)
	r.waitFor(t, "first CAPABILITY", func(f []*media.Frame) bool {
		return firstOfType(f, media.TypeCapability) != nil
	})

	// Switch to monitor 1.
	r.send(t, media.Encode(media.TypeDisplaySelect, media.StreamControl, []byte{0x01}))
	second.push(1, 8, 8)

	r.waitFor(t, "a second CAPABILITY for the new monitor", func(f []*media.Frame) bool {
		n := 0
		for _, fr := range f {
			if fr.Type == media.TypeCapability {
				n++
			}
		}
		return n >= 2
	})
	if atomic.LoadInt32(&built) == 0 {
		t.Fatal("RebuildStack was never called")
	}
}
