package tunnel

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/gorilla/websocket"
)

// scriptedShell prints one line and exits.
type scriptedShell struct {
	ChannelHandler
	exited chan struct{}
	out    func(uint32, []byte)
	closed chan struct{}
}

func (h *scriptedShell) RegisterChannelOutput(_ uint32, cb func(uint32, []byte)) { h.out = cb }
func (h *scriptedShell) UnregisterChannelOutput(uint32)                          {}
func (h *scriptedShell) OpenChannel(id uint32, _, _ int, _ *pty.CommandPolicy) error {
	go func() {
		time.Sleep(50 * time.Millisecond)
		h.out(id, []byte("last words"))
		close(h.exited)
	}()
	return nil
}
func (h *scriptedShell) CloseChannel(uint32)                  { close(h.closed) }
func (h *scriptedShell) ChannelExited(uint32) <-chan struct{} { return h.exited }

// relayBackend accepts one agent on the relay and hands the socket to serve.
func relayBackend(t *testing.T, serve func(conn *websocket.Conn)) *httptest.Server {
	t.Helper()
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
		serve(conn)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// `exit` in a Local terminal used to leave it open and dead.
func TestRelaySessionEndsWithItsShell(t *testing.T) {
	var got []byte
	served := make(chan struct{})
	srv := relayBackend(t, func(conn *websocket.Conn) {
		defer close(served)
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"paired"}`))
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			got = append(got, msg[0])
		}
	})
	h := &scriptedShell{exited: make(chan struct{}), closed: make(chan struct{})}
	c := NewConnector(&config.Config{GatewayURL: srv.URL, AgentID: "a"}, h, nil)
	done := make(chan struct{})
	go func() { c.connectToRelay(srv.URL, "s", nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the relay session outlived its shell")
	}
	<-served
	want := []byte{protocol.TypeACK, protocol.TypeData, protocol.TypeCloseChannel}
	if string(got) != string(want) {
		t.Fatalf("frames %v, want %v", got, want)
	}
	<-h.closed
}

// openShell stays open until it is closed.
type openShell struct {
	ChannelHandler
	closed chan struct{}
}

func (h *openShell) RegisterChannelOutput(uint32, func(uint32, []byte))     {}
func (h *openShell) UnregisterChannelOutput(uint32)                         {}
func (h *openShell) OpenChannel(uint32, int, int, *pty.CommandPolicy) error { return nil }
func (h *openShell) CloseChannel(uint32)                                    { close(h.closed) }

// A relay that stops answering ends the session; one that is only quiet does not.
func TestRelayNoticesADeadConnection(t *testing.T) {
	oldPeriod, oldWait := relayPingPeriod, relayPongWait
	relayPingPeriod, relayPongWait = 50*time.Millisecond, 200*time.Millisecond
	defer func() { relayPingPeriod, relayPongWait = oldPeriod, oldWait }()

	const quiet = 700 * time.Millisecond
	srv := relayBackend(t, func(conn *websocket.Conn) {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"paired"}`))
		_ = conn.SetReadDeadline(time.Now().Add(quiet))
		for { // answers PINGs, and says nothing else
			if _, _, err := conn.ReadMessage(); err != nil {
				break
			}
		}
		time.Sleep(3 * time.Second) // the connection stays open but is dead
	})
	h := &openShell{closed: make(chan struct{})}
	c := NewConnector(&config.Config{GatewayURL: srv.URL, AgentID: "a"}, h, nil)
	start := time.Now()
	done := make(chan struct{})
	go func() { c.connectToRelay(srv.URL, "s", nil); close(done) }()
	select {
	case <-h.closed:
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("the shell outlived a dead connection")
	}
	if took := time.Since(start); took < quiet {
		t.Fatalf("a quiet but healthy session was ended after %s", took)
	}
	<-done
}
