package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/updater"
	"github.com/gorilla/websocket"
)

// Who turned automatic updates off decides about every update, also about one
// that WarnHack asks for.
func TestUpdateNowIsRefusedWhenUpdatesAreOff(t *testing.T) {
	oldVersion := updater.Version
	updater.Version = "1.0.0"
	defer func() { updater.Version = oldVersion }()

	reports := make(chan map[string]string, 4)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/updates/version" {
			fmt.Fprint(w, `{"version":"9.9.9","urgent":true}`)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteMessage(websocket.BinaryMessage, sign(testKey, frame(protocol.TypeUpdateNow, 0, map[string]int{})))
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if f, err := protocol.Decode(msg); err == nil && f.Type == protocol.TypeUpdateNow {
				report := map[string]string{}
				_ = json.Unmarshal(f.Payload, &report)
				reports <- report
			}
		}
	}))
	defer srv.Close()

	c := NewConnector(&config.Config{
		GatewayURL: "ws" + strings.TrimPrefix(srv.URL, "http"), AgentID: "a", CommandSigningKey: testKey,
		UpdateCheckURL: srv.URL + "/updates", AutoUpdate: false,
	}, echoExecer{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.connectAndServe(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	select {
	case r := <-reports:
		if r["status"] != "skipped" || r["latest"] != "9.9.9" || !strings.Contains(r["message"], "AUTO_UPDATE") {
			t.Errorf("report %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	// A second report would mean that an update was tried and failed.
	select {
	case r := <-reports:
		t.Errorf("an update was tried: %v", r)
	case <-time.After(200 * time.Millisecond):
	}
}
