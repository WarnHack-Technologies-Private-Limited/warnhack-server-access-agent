package direct

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wslib "github.com/gorilla/websocket"
)

// After a laptop slept or changed networks nothing answers any more. The session
// has to end; one where simply nothing happens must not.
func TestRelayNoticesADeadConnection(t *testing.T) {
	oldPeriod, oldWait := relayPingPeriod, relayPongWait
	relayPingPeriod, relayPongWait = 50*time.Millisecond, 200*time.Millisecond
	defer func() { relayPingPeriod, relayPongWait = oldPeriod, oldWait }()
	const quiet = 700 * time.Millisecond

	up := wslib.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage()
		_ = c.WriteMessage(wslib.BinaryMessage, encodeFrame(TypeACK, 1, []byte("{}")))
		_ = c.SetReadDeadline(time.Now().Add(quiet))
		_, _, _ = c.ReadMessage() // answers PINGs meanwhile
		time.Sleep(3 * time.Second)
	}))
	defer srv.Close()
	conn, id, err := ConnectViaRelay(srv.URL, "tok", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	start, closed := time.Now(), make(chan bool, 1)
	b := NewBridge(conn, id, func([]byte) {}, func(exited bool) { closed <- exited })
	defer b.Close()
	select {
	case exited := <-closed:
		if took := time.Since(start); took < quiet || exited {
			t.Fatalf("ended after %s, shellExited=%v", took, exited)
		}
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("a dead connection was not noticed")
	}
}

// Closing must not wait for a write that the other side does not take.
func TestCloseWhileAWriteIsStuck(t *testing.T) {
	a, _ := net.Pipe() // nobody reads
	b := NewBridge(a, 1, func([]byte) {}, func(bool) {})
	written := make(chan error, 1)
	go func() { written <- b.Write([]byte(strings.Repeat("x", 100))) }()
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() { b.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close is stuck")
	}
	if err := <-written; err == nil {
		t.Error("the write claims to have succeeded")
	}
}
