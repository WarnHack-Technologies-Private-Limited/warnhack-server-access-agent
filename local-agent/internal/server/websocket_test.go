package server

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
)

const secret = "test-secret"

func wsURL(s string) string { return "ws" + strings.TrimPrefix(s, "http") }

func startAgent(t *testing.T) (*Server, string) {
	t.Helper()
	s := New(&config.Config{SigningSecret: secret, MaxSessionsPerMinute: 100, MaxConcurrentSessions: 2})
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return s, wsURL(srv.URL)
}

// relay plays the backend and the server agent behind it.
func relay(t *testing.T, serve func(c *websocket.Conn)) string {
	t.Helper()
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage() // the terminal size
		send(c, 0x07, "{}")       // ACK
		serve(c)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func send(c *websocket.Conn, typ byte, payload string) {
	b := []byte{typ, 0, 0, 0, 1}
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	_ = c.WriteMessage(websocket.BinaryMessage, append(b, payload...))
}

func openTerminal(t *testing.T, agent, relayURL string) *websocket.Conn {
	t.Helper()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"exp": time.Now().Add(time.Minute).Unix(), "sessionId": "s", "directToken": "d", "relayUrl": relayURL,
		"config": map[string]any{"host": "127.0.0.1", "port": 1, "username": "u"},
	}).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := websocket.DefaultDialer.Dial(agent, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	msg, _ := json.Marshal(map[string]any{"signedConfig": signed, "cols": 80, "rows": 24})
	_ = c.WriteMessage(websocket.TextMessage, msg)
	if _, m, err := c.ReadMessage(); err != nil || !strings.Contains(string(m), "connected") {
		t.Fatalf("not connected: %s %v", m, err)
	}
	return c
}

// readAll returns everything shown until the socket closes, and the close code.
func readAll(t *testing.T, c *websocket.Conn) (string, int) {
	t.Helper()
	var text strings.Builder
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, m, err := c.ReadMessage()
		if err != nil {
			var ce *websocket.CloseError
			if !errors.As(err, &ce) {
				t.Fatalf("no close frame: %v", err)
			}
			return text.String(), ce.Code
		}
		text.Write(m)
	}
}

func waitIdle(t *testing.T, s *Server) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); s.Busy(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the session slot is still held")
		}
	}
}

func TestBrowserLearnsWhyATerminalEnded(t *testing.T) {
	s, agent := startAgent(t)
	c := openTerminal(t, agent, relay(t, func(c *websocket.Conn) {
		send(c, 0x02, "bye")
		send(c, 0x03, "")
		time.Sleep(200 * time.Millisecond)
	}))
	if text, code := readAll(t, c); code != 4009 || !strings.HasPrefix(text, "bye") || !strings.Contains(text, "session ended") {
		t.Errorf("exit: %q, code %d", text, code)
	}
	waitIdle(t, s)

	c = openTerminal(t, agent, relay(t, func(*websocket.Conn) {}))
	if _, code := readAll(t, c); code != websocket.CloseInternalServerErr {
		t.Errorf("lost connection: code %d", code)
	}
	waitIdle(t, s)
}

func TestSilentConnectionsDoNotHoldSessions(t *testing.T) {
	old := configTimeout
	configTimeout = 200 * time.Millisecond
	defer func() { configTimeout = old }()
	s, agent := startAgent(t)
	for i := 0; i < 2; i++ {
		c, _, err := websocket.DefaultDialer.Dial(agent, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	waitIdle(t, s)
}

func TestNotifyIsShownInTheTerminal(t *testing.T) {
	s, agent := startAgent(t)
	stay := make(chan struct{})
	defer close(stay)
	c := openTerminal(t, agent, relay(t, func(*websocket.Conn) { <-stay }))
	time.Sleep(50 * time.Millisecond)
	s.Notify("restarting")
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, m, err := c.ReadMessage(); err != nil || !strings.Contains(string(m), "[WarnHack] restarting") {
		t.Fatalf("%q %v", m, err)
	}
	c.Close()
	waitIdle(t, s)
}

// Any website could use up the connections of a minute, and the web app was then
// told to wait.
func TestForeignPagesDoNotUseUpConnections(t *testing.T) {
	s := New(&config.Config{SigningSecret: secret, MaxSessionsPerMinute: 2, MaxConcurrentSessions: 2})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	dial := func(origin string) int {
		c, resp, err := websocket.DefaultDialer.Dial(wsURL(srv.URL), http.Header{"Origin": {origin}})
		if err == nil {
			c.Close()
		}
		return resp.StatusCode
	}
	for range 5 {
		if code := dial("https://example.com"); code != http.StatusForbidden {
			t.Fatalf("a foreign page got %d", code)
		}
	}
	if code := dial("https://terminal.warnhack.com"); code != http.StatusSwitchingProtocols {
		t.Fatalf("the web app got %d", code)
	}
}
