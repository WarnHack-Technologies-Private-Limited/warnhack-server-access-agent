package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
)

const testSigningKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// ─── URL composition ───────────────────────────────────────────────────────────

// The gateway base URL is configured as https:// because that is what the REST API
// uses. Dialling https:// with a WebSocket dialer fails, so the rewrite is not cosmetic.
func TestBuildURL(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"https://terminalapi.warnhack.com", "wss://terminalapi.warnhack.com/ws/agent"},
		{"http://localhost:5000", "ws://localhost:5000/ws/agent"},
		{"https://example.com/", "wss://example.com/ws/agent"},
		{"https://example.com///", "wss://example.com/ws/agent"},
		{"  https://example.com  ", "wss://example.com/ws/agent"},
		{"wss://already.example", "wss://already.example/ws/agent"},
	}
	for _, tc := range tests {
		if got := BuildURL(tc.in); got != tc.want {
			t.Errorf("BuildURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPathIsTheAgentEndpoint(t *testing.T) {
	if Path != "/ws/agent" {
		t.Fatalf("Path = %q, want /ws/agent", Path)
	}
}

// ─── Test gateway ──────────────────────────────────────────────────────────────

// fakeGateway is a WebSocket server that records what the agent sent and can push
// signed frames back.
type fakeGateway struct {
	srv      *httptest.Server
	upgrader websocket.Upgrader

	mu           sync.Mutex
	heartbeats   []time.Time
	statuses     []gateway.RdpStatus
	metrics      [][]byte
	authHeader   string
	agentIDHdr   string
	versionHdr   string
	capsHdr      string
	acks         []uint32
	errFrames    map[uint32]string
	pings        int
	connections  int
	conn         *websocket.Conn
	connReady    chan struct{}
	rejectWith   int
	signingKey   []byte
	closeOnFirst bool
	updateReport string
}

func newFakeGateway(t *testing.T) *fakeGateway {
	t.Helper()
	key, _ := hex.DecodeString(testSigningKeyHex)
	g := &fakeGateway{
		connReady:  make(chan struct{}, 8),
		signingKey: key,
	}
	g.srv = httptest.NewServer(http.HandlerFunc(g.handle))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGateway) handle(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.authHeader = r.Header.Get("Authorization")
	g.agentIDHdr = r.Header.Get("X-Agent-ID")
	g.versionHdr = r.Header.Get("X-Agent-Version")
	g.capsHdr = r.Header.Get("X-Agent-Capabilities")
	g.connections++
	reject := g.rejectWith
	closeNow := g.closeOnFirst
	g.mu.Unlock()

	if reject != 0 {
		w.WriteHeader(reject)
		return
	}

	conn, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetPingHandler(func(appData string) error {
		g.mu.Lock()
		g.pings++
		g.mu.Unlock()
		return conn.WriteControl(websocket.PongMessage, nil, time.Now().Add(time.Second))
	})

	g.mu.Lock()
	g.conn = conn
	g.mu.Unlock()
	select {
	case g.connReady <- struct{}{}:
	default:
	}

	if closeNow {
		_ = conn.Close()
		return
	}

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		frame, err := gateway.Decode(data)
		if err != nil {
			continue
		}
		g.mu.Lock()
		switch frame.Type {
		case gateway.TypeHeartbeat:
			g.heartbeats = append(g.heartbeats, time.Now())
		case gateway.TypeRDPStatus:
			var s gateway.RdpStatus
			if json.Unmarshal(frame.Payload, &s) == nil {
				g.statuses = append(g.statuses, s)
			}
		case gateway.TypeMetrics:
			g.metrics = append(g.metrics, append([]byte(nil), frame.Payload...))
		case gateway.TypeUpdateNow:
			g.updateReport = string(frame.Payload)
		case gateway.TypeACK:
			g.acks = append(g.acks, frame.ChannelID)
		case gateway.TypeError:
			if g.errFrames == nil {
				g.errFrames = map[uint32]string{}
			}
			g.errFrames[frame.ChannelID] = string(frame.Payload)
		}
		g.mu.Unlock()
	}
}

// sendSignedOffer pushes a correctly signed RDP_OFFER.
func (g *fakeGateway) sendSignedOffer(t *testing.T, offer map[string]any) {
	t.Helper()
	payload, err := json.Marshal(offer)
	if err != nil {
		t.Fatalf("marshal offer: %v", err)
	}
	frame, err := gateway.Encode(&gateway.Frame{
		Type: gateway.TypeRDPOffer, ChannelID: 0, Payload: payload,
	})
	if err != nil {
		t.Fatalf("encode frame: %v", err)
	}
	g.writeSigned(t, frame, true)
}

// writeSigned wraps a frame in the signed envelope. valid=false corrupts the signature.
func (g *fakeGateway) writeSigned(t *testing.T, frame []byte, valid bool) {
	t.Helper()
	ts := time.Now().UnixMilli()
	nonce := "nonce-" + strconv.FormatInt(time.Now().UnixNano(), 16)

	message := []byte(strconv.FormatInt(ts, 10) + ":" + nonce + ":" + hex.EncodeToString(frame))
	mac := hmac.New(sha256.New, g.signingKey)
	mac.Write(message)
	sig := hex.EncodeToString(mac.Sum(nil))
	if !valid {
		sig = strings.Repeat("0", len(sig))
	}

	env, _ := json.Marshal(gateway.SignatureEnvelope{
		Signature: sig, Timestamp: ts, Nonce: nonce,
	})
	buf := make([]byte, 4+len(env)+len(frame))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(env)))
	copy(buf[4:], env)
	copy(buf[4+len(env):], frame)

	g.mu.Lock()
	conn := g.conn
	g.mu.Unlock()
	if conn == nil {
		t.Fatal("no gateway connection to write on")
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, buf); err != nil {
		t.Fatalf("gateway write: %v", err)
	}
}

func (g *fakeGateway) waitForConn(t *testing.T) {
	t.Helper()
	select {
	case <-g.connReady:
	case <-time.After(3 * time.Second):
		t.Fatal("gateway never received a connection")
	}
}

func (g *fakeGateway) snapshot(fn func(*fakeGateway)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	fn(g)
}

// newTestClient builds a client pointed at the fake gateway.
func newTestClient(t *testing.T, g *fakeGateway, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		GatewayURL:        g.srv.URL,
		AgentID:           "agent-test",
		AgentToken:        "token-test",
		SigningKey:        testSigningKeyHex,
		AgentVersion:      "9.9.9",
		Log:               quietLogger(),
		HeartbeatInterval: 60 * time.Millisecond,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// runClient starts Run and returns a stop function.
func runClient(t *testing.T, c *Client) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	return func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run returned %v, want nil on cancellation", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("Run did not return after cancellation")
		}
	}
}

// ─── Authentication ────────────────────────────────────────────────────────────

// The token must be a header. A URL is recorded by every proxy and access log on the
// path, which is why query-parameter auth was removed from the platform entirely.
func TestTokenTravelsInTheAuthorizationHeaderNotTheURL(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	g.snapshot(func(g *fakeGateway) {
		if g.authHeader != "Bearer token-test" {
			t.Errorf("Authorization = %q, want %q", g.authHeader, "Bearer token-test")
		}
		if g.agentIDHdr != "agent-test" {
			t.Errorf("X-Agent-ID = %q", g.agentIDHdr)
		}
	})

	if strings.Contains(c.url, "token-test") {
		t.Errorf("the dial URL contains the token: %s", c.url)
	}
}

// The compiled-in version is reported on every control connection.
func TestAgentVersionIsReportedOnConnect(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	g.snapshot(func(g *fakeGateway) {
		if g.versionHdr != "9.9.9" {
			t.Errorf("X-Agent-Version = %q, want 9.9.9", g.versionHdr)
		}
	})
}

// ─── Heartbeat ─────────────────────────────────────────────────────────────────

// The real interval rather than the fast one of the tests. It differs from the server
// agent's on purpose.
func TestHeartbeatIntervalIsThirtySecondsByDefault(t *testing.T) {
	c, err := New(Config{
		GatewayURL: "https://example.com",
		AgentToken: "t",
		SigningKey: testSigningKeyHex,
		Log:        quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.interval != 30*time.Second {
		t.Errorf("default heartbeat interval = %v, want 30s", c.interval)
	}

	const linuxAgentPingPeriod = 20 * time.Second
	if c.interval == linuxAgentPingPeriod {
		t.Fatal("heartbeat interval matches server-agent's 20s, which is outside the permitted window")
	}

	minSec, maxSec := config.HeartbeatWindow()
	if c.interval < time.Duration(minSec)*time.Second || c.interval > time.Duration(maxSec)*time.Second {
		t.Errorf("interval %v is outside the required %d-%ds window", c.interval, minSec, maxSec)
	}
}

// The read deadline must agree with the gateway's own 90-second staleness window,
// so the two sides declare death at the same time.
func TestReadDeadlineMatchesTheGatewayStalenessWindow(t *testing.T) {
	c, err := New(Config{
		GatewayURL: "https://example.com", AgentToken: "t",
		SigningKey: testSigningKeyHex, Log: quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := c.interval * readDeadlineMultiple; got != 90*time.Second {
		t.Errorf("read deadline = %v, want 90s like the gateway", got)
	}
}

// A heartbeat write must not be allowed to stretch the interval past the 35-second
// ceiling. 30s interval + 5s write budget is exactly at the limit; a 10s budget is not.
func TestHeartbeatWriteDeadlineKeepsTheIntervalInsideTheWindow(t *testing.T) {
	_, maxSec := config.HeartbeatWindow()
	worst := 30*time.Second + heartbeatWriteDeadline

	if worst > time.Duration(maxSec)*time.Second {
		t.Errorf("worst-case heartbeat gap %v exceeds the %ds ceiling", worst, maxSec)
	}
}

// Both a transport ping and an application HEARTBEAT frame go out. They prove different
// things: the ping keeps the socket alive, the frame is what the gateway records as
// liveness. Sending only the ping would keep the socket open while the gateway marked
// the agent offline.
func TestHeartbeatSendsBothAPingAndAFrame(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var frames, pings int
		g.snapshot(func(g *fakeGateway) {
			frames, pings = len(g.heartbeats), g.pings
		})
		if frames >= 2 && pings >= 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}

	var frames, pings int
	g.snapshot(func(g *fakeGateway) { frames, pings = len(g.heartbeats), g.pings })
	t.Errorf("after 3s: %d heartbeat frames and %d pings, want at least 2 of each", frames, pings)
}

// The first heartbeat goes out immediately, not after a full interval. An agent
// has 60 seconds from boot to an established connection, and waiting 30 of them to
// prove liveness spends half the budget for nothing.
func TestFirstHeartbeatIsImmediate(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.HeartbeatInterval = 10 * time.Second // long enough that a tick cannot fire
	})
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		g.snapshot(func(g *fakeGateway) { n = len(g.heartbeats) })
		if n >= 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("no heartbeat within 2s despite a 10s interval: the first one is not immediate")
}

// ─── RDP_OFFER ─────────────────────────────────────────────────────────────────

func TestSignedOfferReachesTheHandler(t *testing.T) {
	g := newFakeGateway(t)

	got := make(chan *gateway.RdpOffer, 1)
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.OnOffer = func(_ context.Context, o *gateway.RdpOffer, _ StatusReporter) {
			got <- o
		}
	})
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	g.sendSignedOffer(t, map[string]any{
		"sessionId":     "sess-42",
		"relayToken":    "rt-secret",
		"relayUrl":      "wss://relay.example",
		"qualityPreset": "balanced",
		"windowsSecret": "pa55",
		"expiresInSec":  900,
	})

	select {
	case o := <-got:
		if o.SessionID != "sess-42" {
			t.Errorf("sessionId = %q", o.SessionID)
		}
		if o.RelayToken != "rt-secret" {
			t.Errorf("relayToken = %q", o.RelayToken)
		}
		if string(o.WindowsSecret) != "pa55" {
			t.Errorf("windowsSecret = %q", o.WindowsSecret)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the handler never received the offer")
	}
}

// A bad signature must not reach the handler. This is the check that stops a
// compromised gateway from opening desktop sessions.
func TestOfferWithABadSignatureIsDropped(t *testing.T) {
	g := newFakeGateway(t)

	called := make(chan struct{}, 1)
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.OnOffer = func(context.Context, *gateway.RdpOffer, StatusReporter) {
			called <- struct{}{}
		}
	})
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	payload, _ := json.Marshal(map[string]any{
		"sessionId": "s", "relayToken": "t", "relayUrl": "wss://r",
	})
	frame, _ := gateway.Encode(&gateway.Frame{Type: gateway.TypeRDPOffer, Payload: payload})
	g.writeSigned(t, frame, false) // corrupted signature

	select {
	case <-called:
		t.Fatal("an offer with an invalid signature reached the handler")
	case <-time.After(400 * time.Millisecond):
	}
}

// An unsigned offer must be refused too. Otherwise verification is trivially bypassed
// by simply not signing.
func TestUnsignedOfferIsRefused(t *testing.T) {
	g := newFakeGateway(t)

	called := make(chan struct{}, 1)
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.OnOffer = func(context.Context, *gateway.RdpOffer, StatusReporter) {
			called <- struct{}{}
		}
	})
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	payload, _ := json.Marshal(map[string]any{
		"sessionId": "s", "relayToken": "t", "relayUrl": "wss://r",
	})
	frame, _ := gateway.Encode(&gateway.Frame{Type: gateway.TypeRDPOffer, Payload: payload})

	g.mu.Lock()
	conn := g.conn
	g.mu.Unlock()
	if err := conn.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatalf("write: %v", err)
	}

	select {
	case <-called:
		t.Fatal("an unsigned RDP_OFFER reached the handler")
	case <-time.After(400 * time.Millisecond):
	}
}

// With no signing key the client must still connect and heartbeat — an operator needs
// to see a host that is online and refusing sessions, not one that vanished — but it
// must refuse every offer.
func TestWithoutASigningKeyTheClientConnectsButRefusesOffers(t *testing.T) {
	g := newFakeGateway(t)

	called := make(chan struct{}, 1)
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.SigningKey = ""
		cfg.OnOffer = func(context.Context, *gateway.RdpOffer, StatusReporter) {
			called <- struct{}{}
		}
	})
	if c.verifier != nil {
		t.Fatal("a verifier was built with no key")
	}

	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t) // it still connects

	// And still heartbeats.
	deadline := time.Now().Add(2 * time.Second)
	beat := false
	for time.Now().Before(deadline) {
		g.snapshot(func(g *fakeGateway) { beat = len(g.heartbeats) > 0 })
		if beat {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !beat {
		t.Error("no heartbeat sent without a signing key")
	}

	payload, _ := json.Marshal(map[string]any{
		"sessionId": "s", "relayToken": "t", "relayUrl": "wss://r",
	})
	frame, _ := gateway.Encode(&gateway.Frame{Type: gateway.TypeRDPOffer, Payload: payload})
	g.writeSigned(t, frame, true)

	select {
	case <-called:
		t.Fatal("an offer was handled with no key to verify it")
	case <-time.After(400 * time.Millisecond):
	}
}

// A malformed offer must not take the connection down: the session fails, the agent
// stays online for the next one.
func TestAMalformedOfferDoesNotKillTheConnection(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.OnOffer = func(context.Context, *gateway.RdpOffer, StatusReporter) {}
	})
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	// Valid signature over an offer with no relayUrl.
	frame, _ := gateway.Encode(&gateway.Frame{
		Type:    gateway.TypeRDPOffer,
		Payload: []byte(`{"sessionId":"s"}`),
	})
	g.writeSigned(t, frame, true)

	before := 0
	g.snapshot(func(g *fakeGateway) { before = len(g.heartbeats) })

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var now int
		g.snapshot(func(g *fakeGateway) { now = len(g.heartbeats) })
		if now > before {
			return // still beating, connection survived
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("heartbeats stopped after a malformed offer: the connection did not survive")
}

// Frames for features this agent does not implement must be ignored, not fatal. A
// gateway that mistakes it for a Linux agent would otherwise knock it offline.
func TestFramesThisAgentDoesNotHandleAreIgnored(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	g.mu.Lock()
	conn := g.conn
	g.mu.Unlock()

	for _, ft := range []byte{gateway.TypeResize, gateway.TypeData, gateway.TypeFileList} {
		frame, _ := gateway.Encode(&gateway.Frame{Type: ft, ChannelID: 1, Payload: []byte("x")})
		if err := conn.WriteMessage(websocket.BinaryMessage, frame); err != nil {
			t.Fatalf("write %s: %v", gateway.TypeName(ft), err)
		}
	}

	before := 0
	g.snapshot(func(g *fakeGateway) { before = len(g.heartbeats) })
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var now int
		g.snapshot(func(g *fakeGateway) { now = len(g.heartbeats) })
		if now > before {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the connection stopped heartbeating after unhandled frames")
}

// ─── RDP_STATUS ────────────────────────────────────────────────────────────────

func TestSendRdpStatusReachesTheGateway(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	// The connection is established asynchronously; retry briefly rather than racing.
	var sendErr error
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sendErr = c.SendRdpStatus(gateway.RdpStatus{
			SessionID: "s-1", State: gateway.StateStreaming,
			Encoder: "mediafoundation-h264", CaptureWidth: 1280, CaptureHeight: 1024,
		})
		if sendErr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sendErr != nil {
		t.Fatalf("SendRdpStatus: %v", sendErr)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var found bool
		g.snapshot(func(g *fakeGateway) {
			for _, s := range g.statuses {
				if s.SessionID == "s-1" && s.State == gateway.StateStreaming &&
					s.CaptureWidth == 1280 {
					found = true
				}
			}
		})
		if found {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the gateway never received the status")
}

// Between connections a status send must fail cleanly rather than panic on a nil
// connection. A session goroutine reporting progress during a reconnect is ordinary.
func TestSendRdpStatusWhileDisconnectedReturnsErrNotConnected(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)

	err := c.SendRdpStatus(gateway.RdpStatus{SessionID: "s", State: gateway.StateJoining})
	if err != ErrNotConnected {
		t.Errorf("SendRdpStatus before connecting = %v, want ErrNotConnected", err)
	}
	if c.Connected() {
		t.Error("Connected() = true before any connection")
	}
}

// ─── Reconnection ──────────────────────────────────────────────────────────────

// Reconnect without a limit. A gateway that drops every connection
// must not stop the agent trying.
func TestReconnectsAfterTheGatewayDropsTheConnection(t *testing.T) {
	g := newFakeGateway(t)
	g.mu.Lock()
	g.closeOnFirst = true
	g.mu.Unlock()

	c := newTestClient(t, g, func(cfg *Config) {
		cfg.HeartbeatInterval = 40 * time.Millisecond
	})
	stop := runClient(t, c)
	defer stop()

	// backoff.Delay(0) is about 1 second, so allow room for two attempts.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		g.snapshot(func(g *fakeGateway) { n = g.connections })
		if n >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	var n int
	g.snapshot(func(g *fakeGateway) { n = g.connections })
	t.Errorf("saw %d connection attempts, want at least 2", n)
}

// A 401 must not stop the agent. Exiting would hand the restart to the SCM's 5-second
// timer, a tighter loop than backoff's 60-second ceiling.
func TestA401DoesNotStopTheRunLoop(t *testing.T) {
	g := newFakeGateway(t)
	g.mu.Lock()
	g.rejectWith = http.StatusUnauthorized
	g.mu.Unlock()

	c := newTestClient(t, g, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	err := c.Run(ctx)
	if err != nil {
		t.Errorf("Run returned %v after a 401, want nil (it should keep retrying then stop on ctx)", err)
	}
	var n int
	g.snapshot(func(g *fakeGateway) { n = g.connections })
	if n < 1 {
		t.Error("no dial attempt was made")
	}
}

// Run must return nil on cancellation. service.Runner treats a nil return as an
// intentional stop, so the SCM does not fire recovery actions on a service an
// administrator stopped.
func TestRunReturnsNilOnCancellation(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	g.waitForConn(t)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return within 3s of cancellation")
	}
}

// Regression: cancellation must interrupt a blocked read, not wait out the read
// deadline.
//
// The read deadline is three heartbeat intervals. With the production 30s interval that
// is 90 seconds, and service.StopTimeout is 10 — so an agent that only noticed
// cancellation when the deadline expired would be killed by the SCM on every
// administrator-requested stop, making a clean stop indistinguishable from a crash.
// The interval here is deliberately long so the test fails if the fix is removed.
func TestCancellationInterruptsABlockedReadPromptly(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, func(cfg *Config) {
		// Read deadline becomes 30s. The gateway sends nothing, so the read loop is
		// parked on ReadMessage with no traffic to wake it.
		cfg.HeartbeatInterval = 10 * time.Second
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	g.waitForConn(t)
	// Let the read loop settle into a blocking read.
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("Run took %v to return, want well under the %v read deadline",
				elapsed, 10*time.Second*readDeadlineMultiple)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return: cancellation did not interrupt the blocked read")
	}
}

// An unreachable gateway must not make Run return; it retries until cancelled.
func TestRunKeepsRetryingAnUnreachableGateway(t *testing.T) {
	c, err := New(Config{
		// Port 1 on loopback refuses immediately, so this does not depend on DNS or a
		// network timeout.
		GatewayURL: "http://127.0.0.1:1",
		AgentToken: "t",
		SigningKey: testSigningKeyHex,
		Log:        quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()

	start := time.Now()
	if err := c.Run(ctx); err != nil {
		t.Errorf("Run = %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Errorf("Run returned after %v, want it to keep retrying until the context expired", elapsed)
	}
}

// ─── Construction ──────────────────────────────────────────────────────────────

func TestNewRejectsMissingRequiredConfig(t *testing.T) {
	if _, err := New(Config{AgentToken: "t"}); err == nil {
		t.Error("New accepted an empty GatewayURL")
	}
	if _, err := New(Config{GatewayURL: "https://x"}); err == nil {
		t.Error("New accepted an empty AgentToken")
	}
}

func TestNewRejectsAMalformedSigningKey(t *testing.T) {
	if _, err := New(Config{
		GatewayURL: "https://x", AgentToken: "t",
		SigningKey: "nothex", Log: quietLogger(),
	}); err == nil {
		t.Error("New accepted a non-hex signing key")
	}
}

// ─── File channels ─────────────────────────────────────────────────────────────

// fakeFiles records what the control client hands the file service.
type fakeFiles struct {
	mu      sync.Mutex
	open    map[uint32]string
	names   map[uint32]string
	handled []byte        // frame types
	hang    chan struct{} // operations on channel 6 do not return until it is closed
}

func (f *fakeFiles) OpenChannel(id uint32, userID, userName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open == nil {
		f.open = map[uint32]string{}
		f.names = map[uint32]string{}
	}
	f.open[id] = userID
	f.names[id] = userName
}
func (f *fakeFiles) IsOpen(id uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.open[id]
	return ok
}
func (f *fakeFiles) CloseChannel(id uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.open, id)
}
func (f *fakeFiles) HandleFrame(fr *gateway.Frame) {
	if f.hang != nil && fr.ChannelID == 6 {
		<-f.hang
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handled = append(f.handled, fr.Type)
}

func withFiles(ff *fakeFiles) func(*Config) {
	return func(cfg *Config) {
		cfg.OrgID = "org-1"
		cfg.ServerID = "srv-1"
		cfg.Capabilities = []string{"rdp", "files"}
		cfg.NewFiles = func(func([]byte) error) FileService { return ff }
	}
}

func openChannelFrame(t *testing.T, ch uint32, body map[string]any) []byte {
	t.Helper()
	payload, _ := json.Marshal(body)
	raw, err := gateway.Encode(&gateway.Frame{Type: gateway.TypeOpenChannel, ChannelID: ch, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func validOpen() map[string]any {
	return map[string]any{
		"userId": "u-1", "orgId": "org-1", "serverId": "srv-1",
		"permission": "connect", "channelType": "files",
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestCapabilitiesAreReportedOnConnect(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, withFiles(&fakeFiles{}))
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)
	g.snapshot(func(g *fakeGateway) {
		if g.capsHdr != "rdp,files" {
			t.Errorf("X-Agent-Capabilities = %q", g.capsHdr)
		}
	})
}

func TestSignedFileChannelOpensAndServesFrames(t *testing.T) {
	g := newFakeGateway(t)
	ff := &fakeFiles{}
	c := newTestClient(t, g, withFiles(ff))
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	g.writeSigned(t, openChannelFrame(t, 5, validOpen()), true)
	waitFor(t, "ACK for channel 5", func() bool {
		var ok bool
		g.snapshot(func(g *fakeGateway) {
			for _, a := range g.acks {
				ok = ok || a == 5
			}
		})
		return ok
	})

	// File frames themselves are unsigned, like server-agent: the signed OPEN_CHANNEL is
	// what authorizes the channel.
	list, _ := gateway.Encode(&gateway.Frame{Type: gateway.TypeFileList, ChannelID: 5, Payload: []byte(`{"path":"/"}`)})
	g.mu.Lock()
	_ = g.conn.WriteMessage(websocket.BinaryMessage, list)
	g.mu.Unlock()
	waitFor(t, "FILE_LIST reaching the file service", func() bool {
		ff.mu.Lock()
		defer ff.mu.Unlock()
		return len(ff.handled) == 1 && ff.handled[0] == gateway.TypeFileList
	})
	ff.mu.Lock()
	if ff.open[5] != "u-1" {
		t.Errorf("channel 5 opened for %q", ff.open[5])
	}
	ff.mu.Unlock()
}

func TestUnsignedOpenChannelIsRefused(t *testing.T) {
	g := newFakeGateway(t)
	ff := &fakeFiles{}
	c := newTestClient(t, g, withFiles(ff))
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	g.mu.Lock()
	_ = g.conn.WriteMessage(websocket.BinaryMessage, openChannelFrame(t, 6, validOpen()))
	g.mu.Unlock()
	waitFor(t, "ERROR for the unsigned open", func() bool {
		var msg string
		g.snapshot(func(g *fakeGateway) { msg = g.errFrames[6] })
		return strings.Contains(msg, "signed")
	})
	if ff.IsOpen(6) {
		t.Fatal("an unsigned OPEN_CHANNEL opened a channel")
	}
}

func TestOpenChannelIsAuthorizedAgainstTheBinding(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"terminal channel", func(m map[string]any) { m["channelType"] = "pty" }, "not available"},
		{"exec channel", func(m map[string]any) { m["channelType"] = "exec" }, "not available"},
		{"other org", func(m map[string]any) { m["orgId"] = "org-2" }, "organization"},
		{"other server", func(m map[string]any) { m["serverId"] = "srv-2" }, "different server"},
		{"no user", func(m map[string]any) { delete(m, "userId") }, "no user"},
		{"viewer permission", func(m map[string]any) { m["permission"] = "view" }, "permission"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newFakeGateway(t)
			ff := &fakeFiles{}
			c := newTestClient(t, g, withFiles(ff))
			stop := runClient(t, c)
			defer stop()
			g.waitForConn(t)

			ch := uint32(10 + i)
			body := validOpen()
			tc.mutate(body)
			g.writeSigned(t, openChannelFrame(t, ch, body), true)
			waitFor(t, "ERROR", func() bool {
				var msg string
				g.snapshot(func(g *fakeGateway) { msg = g.errFrames[ch] })
				return strings.Contains(msg, tc.want)
			})
			if ff.IsOpen(ch) {
				t.Fatal("refused channel was opened")
			}
		})
	}
}

func TestFileFrameOnUnopenedChannelIsRefused(t *testing.T) {
	g := newFakeGateway(t)
	ff := &fakeFiles{}
	c := newTestClient(t, g, withFiles(ff))
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	list, _ := gateway.Encode(&gateway.Frame{Type: gateway.TypeFileList, ChannelID: 9, Payload: []byte(`{}`)})
	g.mu.Lock()
	_ = g.conn.WriteMessage(websocket.BinaryMessage, list)
	g.mu.Unlock()
	waitFor(t, "channel-not-authorized ERROR", func() bool {
		var msg string
		g.snapshot(func(g *fakeGateway) { msg = g.errFrames[9] })
		return msg == "channel not authorized"
	})
	ff.mu.Lock()
	defer ff.mu.Unlock()
	if len(ff.handled) != 0 {
		t.Fatal("a frame on an unopened channel reached the file service")
	}
}

func TestWithoutAFileServiceOpenChannelIsExplained(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	g.writeSigned(t, openChannelFrame(t, 3, validOpen()), true)
	waitFor(t, "ERROR", func() bool {
		var msg string
		g.snapshot(func(g *fakeGateway) { msg = g.errFrames[3] })
		return strings.Contains(msg, "does not serve files")
	})
}

func TestConnectionLossClosesAllFileChannels(t *testing.T) {
	g := newFakeGateway(t)
	ff := &fakeFiles{}
	c := newTestClient(t, g, withFiles(ff))
	stop := runClient(t, c)
	g.waitForConn(t)
	g.writeSigned(t, openChannelFrame(t, 5, validOpen()), true)
	waitFor(t, "channel open", func() bool { return ff.IsOpen(5) })

	g.mu.Lock()
	_ = g.conn.Close()
	g.mu.Unlock()
	waitFor(t, "the channel to close after the connection dropped", func() bool { return !ff.IsOpen(5) })
	stop()
}

// A file operation that never returns, for example on a network drive that has gone away, used
// to keep the agent offline until it was restarted.
func TestAHungFileOperationDoesNotTakeTheAgentOffline(t *testing.T) {
	oldWait, oldEnd := fileQueueWait, fileWorkerEnd
	fileQueueWait, fileWorkerEnd = 50*time.Millisecond, 100*time.Millisecond
	defer func() { fileQueueWait, fileWorkerEnd = oldWait, oldEnd }()

	g := newFakeGateway(t)
	ff := &fakeFiles{hang: make(chan struct{})}
	c := newTestClient(t, g, withFiles(ff))
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)
	g.writeSigned(t, openChannelFrame(t, 6, validOpen()), true)
	waitFor(t, "channel open", func() bool { return ff.IsOpen(6) })

	list, _ := gateway.Encode(&gateway.Frame{Type: gateway.TypeFileList, ChannelID: 6, Payload: []byte("{}")})
	g.mu.Lock()
	for i := 0; i < fileQueueDepth+3; i++ {
		_ = g.conn.WriteMessage(websocket.BinaryMessage, list)
	}
	g.mu.Unlock()
	waitFor(t, "an answer that the disk does not respond", func() bool {
		var msg string
		g.snapshot(func(g *fakeGateway) { msg = g.errFrames[6] })
		return strings.Contains(msg, "not responding")
	})

	g.mu.Lock()
	_ = g.conn.Close()
	g.mu.Unlock()
	g.waitForConn(t) // reconnected although the operation is still stuck
	g.writeSigned(t, openChannelFrame(t, 7, validOpen()), true)
	waitFor(t, "a channel on the new connection", func() bool { return ff.IsOpen(7) })

	close(ff.hang) // the old worker ends now, and must not take channel 7 with it
	waitFor(t, "the old channel to close", func() bool { return !ff.IsOpen(6) })
	if !ff.IsOpen(7) {
		t.Error("the old connection's cleanup closed a channel of the new one")
	}
}

func TestUpdateNowIsAnswered(t *testing.T) {
	g := newFakeGateway(t)
	c := newTestClient(t, g, nil)
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)
	raw, _ := gateway.Encode(&gateway.Frame{Type: gateway.TypeUpdateNow})
	g.writeSigned(t, raw, true)
	waitFor(t, "a report", func() bool {
		var r string
		g.snapshot(func(g *fakeGateway) { r = g.updateReport })
		return strings.Contains(r, `"status":"skipped"`)
	})
}

// ─── Metrics ───────────────────────────────────────────────────────────────────

// The first report goes out on connect and later ones follow on the interval, so the Monitor
// page fills in at once and stays fresh inside the gateway's 30-second staleness window.
func TestMetricsAreReportedOnConnectAndThenPeriodically(t *testing.T) {
	g := newFakeGateway(t)
	var calls atomic.Int32
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.MetricsInterval = 40 * time.Millisecond
		cfg.Metrics = func() []byte {
			calls.Add(1)
			return []byte(`{"cpu":12.5}`)
		}
	})
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	waitFor(t, "three metrics frames", func() bool {
		var n int
		g.snapshot(func(g *fakeGateway) { n = len(g.metrics) })
		return n >= 3
	})
	g.snapshot(func(g *fakeGateway) {
		if string(g.metrics[0]) != `{"cpu":12.5}` {
			t.Errorf("payload = %q", g.metrics[0])
		}
	})
}

// A tick whose collection failed sends nothing rather than an empty frame the gateway would
// log as an invalid payload.
func TestAnEmptyMetricsPayloadIsNotSent(t *testing.T) {
	g := newFakeGateway(t)
	var calls atomic.Int32
	c := newTestClient(t, g, func(cfg *Config) {
		cfg.MetricsInterval = 20 * time.Millisecond
		cfg.Metrics = func() []byte { calls.Add(1); return nil }
	})
	stop := runClient(t, c)
	defer stop()
	g.waitForConn(t)

	waitFor(t, "several collection attempts", func() bool { return calls.Load() >= 3 })
	g.snapshot(func(g *fakeGateway) {
		if len(g.metrics) != 0 {
			t.Errorf("%d metrics frames sent for empty payloads, want 0", len(g.metrics))
		}
	})
}
