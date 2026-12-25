package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/updater"
	"github.com/gorilla/websocket"
)

// chattyHandler keeps calling a channel's output callback, also after the
// channel was closed: the spawner's read loop does that when it has already
// looked the callback up.
type chattyHandler struct {
	mu   sync.Mutex
	outs map[uint32]func(uint32, []byte)
	wg   sync.WaitGroup
}

func (h *chattyHandler) RegisterChannelOutput(id uint32, cb func(uint32, []byte)) {
	h.mu.Lock()
	h.outs[id] = cb
	h.mu.Unlock()
}
func (h *chattyHandler) UnregisterChannelOutput(uint32) {}
func (h *chattyHandler) OpenChannel(id uint32, _, _ int, _ *pty.CommandPolicy) error {
	h.mu.Lock()
	cb := h.outs[id]
	h.mu.Unlock()
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for end := time.Now().Add(700 * time.Millisecond); time.Now().Before(end); {
			cb(id, []byte("output"))
		}
	}()
	return nil
}
func (h *chattyHandler) WriteToChannel(uint32, []byte) error  { return nil }
func (h *chattyHandler) ResizeChannel(uint32, int, int) error { return nil }
func (h *chattyHandler) CloseChannel(uint32)                  {}

// Output, PONGs and file responses all write to the relay socket, and output
// goes on after the session ends. Either used to panic the whole agent.
func TestRelaySurvivesConcurrentWritesAndLateOutput(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(file, make([]byte, 1<<20), 0644)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" { // token refresh
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"paired"}`))
		go func() {
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		}()
		send := func(typ byte, payload []byte) {
			_ = conn.WriteMessage(websocket.BinaryMessage, protocol.Encode(&protocol.Frame{Type: typ, ChannelID: 1, Payload: payload}))
		}
		req, _ := json.Marshal(map[string]string{"path": file, "requestId": "r"})
		for i := 0; i < 50; i++ {
			send(protocol.TypeData, []byte("\x00PING\x00"))
			send(protocol.TypeFileDownload, req)
			time.Sleep(4 * time.Millisecond)
		}
		send(protocol.TypeCloseChannel, nil)
		time.Sleep(100 * time.Millisecond)
	}))
	defer srv.Close()

	h := &chattyHandler{outs: map[uint32]func(uint32, []byte){}}
	c := NewConnector(&config.Config{GatewayURL: srv.URL, AgentID: "a"}, h, nil)
	done := make(chan struct{})
	go func() { c.connectToRelay(srv.URL, "s", nil); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("relay session did not end")
	}
	h.wg.Wait() // a blocked callback would hang here
}

func TestDialReportsVersionAndAuthRejection(t *testing.T) {
	status := http.StatusUnauthorized
	var version string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version = r.Header.Get("X-Agent-Version")
		w.WriteHeader(status)
	}))
	defer srv.Close()
	c := NewConnector(&config.Config{GatewayURL: srv.URL, AgentID: "a"}, &chattyHandler{}, nil)

	if err := c.connectAndServe(context.Background()); !errors.Is(err, errAuthRejected) {
		t.Errorf("401 not recognised: %v", err)
	}
	if version != updater.Version {
		t.Errorf("version header %q", version)
	}
	status = http.StatusBadGateway // the backend restarting is not an auth problem
	if err := c.connectAndServe(context.Background()); err == nil || errors.Is(err, errAuthRejected) {
		t.Errorf("502 treated as rejected credentials: %v", err)
	}
}
