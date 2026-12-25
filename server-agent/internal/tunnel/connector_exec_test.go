// ============================================================
// Exec must not block the tunnel read loop
// ============================================================
// handleFrame is called inline from the websocket read loop. A slow
// command executed there stalled every other frame for the agent and
// starved ReadMessage past pongWait, so the tunnel dropped mid-build.
// These tests prove handleFrame returns immediately for TYPE_EXEC, that
// concurrent commands complete independently, and that a full slot pool
// answers "busy" instead of queueing.
// ============================================================

package tunnel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/security"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/gorilla/websocket"
)

// sleepExecer is a handler whose commands take the number of milliseconds
// named in the command string ("sleep:300"), or block until released.
type sleepExecer struct {
	ChannelHandler
	release chan struct{}
}

func (s *sleepExecer) ExecCommand(command, cwd string, timeout time.Duration, onOutput func(string, []byte)) *pty.ExecResult {
	if command == "block" {
		<-s.release
	} else if d, err := time.ParseDuration(strings.TrimPrefix(command, "sleep:") + "ms"); err == nil {
		time.Sleep(d)
	}
	return &pty.ExecResult{ExitCode: 0, Stdout: []byte(command)}
}

// newExecTestConnector wires a Connector to a real websocket pair and
// returns a channel of EXEC_RESPONSE payloads the "gateway" side received.
func newExecTestConnector(t *testing.T, h *sleepExecer) (*Connector, <-chan map[string]interface{}) {
	t.Helper()
	responses := make(chan map[string]interface{}, 32)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			f, err := protocol.Decode(msg)
			if err != nil || f.Type != protocol.TypeExecResp {
				continue
			}
			var resp map[string]interface{}
			if json.Unmarshal(f.Payload, &resp) == nil {
				responses <- resp
			}
		}
	}))
	t.Cleanup(srv.Close)

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	c := &Connector{
		handler:    h,
		conn:       conn,
		authorizer: security.NewAgentAuthorizer("agent-1", "", ""),
		execSlots:  make(chan struct{}, maxConcurrentExecs),
	}
	return c, responses
}

func authorizeExecChannel(t *testing.T, c *Connector, ch uint32) {
	t.Helper()
	if err := c.authorizer.ValidateOpenChannel(ch, &security.ChannelAuthContext{UserID: "u1", Permission: "connect"}); err != nil {
		t.Fatalf("authorize: %v", err)
	}
}

func execFrame(ch uint32, requestID, command string) *protocol.Frame {
	payload, _ := json.Marshal(map[string]interface{}{"requestId": requestID, "command": command, "timeoutMs": 10000})
	return &protocol.Frame{Type: protocol.TypeExec, ChannelID: ch, Payload: payload}
}

func waitResponse(t *testing.T, responses <-chan map[string]interface{}) map[string]interface{} {
	t.Helper()
	select {
	case r := <-responses:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no EXEC_RESPONSE received")
		return nil
	}
}

func TestExecDoesNotBlockReadLoop(t *testing.T) {
	h := &sleepExecer{release: make(chan struct{})}
	c, responses := newExecTestConnector(t, h)
	authorizeExecChannel(t, c, 1)
	authorizeExecChannel(t, c, 2)

	start := time.Now()
	c.handleFrame(execFrame(1, "slow", "block"))
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Fatalf("handleFrame blocked the read loop for %v", took)
	}

	// A second, quick command finishes while the first is still running.
	c.handleFrame(execFrame(2, "fast", "sleep:10"))
	if r := waitResponse(t, responses); r["requestId"] != "fast" {
		t.Fatalf("expected the fast command to finish first, got %v", r["requestId"])
	}

	close(h.release)
	if r := waitResponse(t, responses); r["requestId"] != "slow" {
		t.Fatalf("expected the slow command's response, got %v", r["requestId"])
	}
}

func TestExecBusyWhenSlotsFull(t *testing.T) {
	h := &sleepExecer{release: make(chan struct{})}
	c, responses := newExecTestConnector(t, h)

	for i := 0; i < maxConcurrentExecs; i++ {
		ch := uint32(10 + i)
		authorizeExecChannel(t, c, ch)
		c.handleFrame(execFrame(ch, "hold", "block"))
	}
	authorizeExecChannel(t, c, 99)
	c.handleFrame(execFrame(99, "overflow", "sleep:1"))

	r := waitResponse(t, responses)
	if r["requestId"] != "overflow" || r["busy"] != true || r["exitCode"].(float64) != -1 {
		t.Fatalf("expected an immediate busy reply, got %v", r)
	}

	close(h.release)
	for i := 0; i < maxConcurrentExecs; i++ {
		waitResponse(t, responses)
	}
	// The slot is released just after the response is sent.
	for end := time.Now().Add(time.Second); len(c.execSlots) != 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if len(c.execSlots) != 0 {
		t.Fatalf("slots leaked: %d still held", len(c.execSlots))
	}
}
