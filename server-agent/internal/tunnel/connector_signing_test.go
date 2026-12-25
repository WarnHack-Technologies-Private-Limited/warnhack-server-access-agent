// ============================================================
// Commands without a valid signature must not be obeyed
// ============================================================

package tunnel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/gorilla/websocket"
)

const testKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

var nonce int

// sign wraps a frame the way the gateway does.
func sign(key string, frame []byte) []byte {
	nonce++
	ts, id := time.Now().UnixMilli(), fmt.Sprintf("n%d", nonce)
	raw, _ := hex.DecodeString(key)
	mac := hmac.New(sha256.New, raw)
	fmt.Fprintf(mac, "%d:%s:%s", ts, id, hex.EncodeToString(frame))
	head, _ := json.Marshal(map[string]interface{}{"signature": hex.EncodeToString(mac.Sum(nil)), "timestamp": ts, "nonce": id})
	out := binary.BigEndian.AppendUint32(nil, uint32(len(head)))
	return append(append(out, head...), frame...)
}

func frame(typ byte, ch uint32, payload interface{}) []byte {
	body, _ := json.Marshal(payload)
	return protocol.Encode(&protocol.Frame{Type: typ, ChannelID: ch, Payload: body})
}

// echoExecer answers every command with its own text.
type echoExecer struct{ ChannelHandler }

func (echoExecer) ExecCommand(command, _ string, _ time.Duration, _ func(string, []byte)) *pty.ExecResult {
	return &pty.ExecResult{Stdout: []byte(command)}
}
func (echoExecer) ActiveCount() int    { return 0 }
func (echoExecer) CloseChannel(uint32) {}

// runAgainstGateway connects an agent to a gateway that sends `messages`, and
// returns the ids of the commands that ran before the last one ("end").
func runAgainstGateway(t *testing.T, offers *[]*pty.CommandPolicy, messages ...[]byte) []string {
	t.Helper()
	ran := make(chan string, 16)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for _, m := range messages {
			_ = conn.WriteMessage(websocket.BinaryMessage, m)
			time.Sleep(20 * time.Millisecond) // commands run at the same time
		}
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if f, err := protocol.Decode(msg); err == nil && f.Type == protocol.TypeExecResp {
				var resp struct {
					RequestID string `json:"requestId"`
				}
				_ = json.Unmarshal(f.Payload, &resp)
				ran <- resp.RequestID
			}
		}
	}))
	defer srv.Close()

	c := NewConnector(&config.Config{GatewayURL: "ws" + strings.TrimPrefix(srv.URL, "http"), AgentID: "a", CommandSigningKey: testKey}, echoExecer{}, nil)
	c.SetDirectOfferHandler(func(_, _ string, _ int, p *pty.CommandPolicy) { *offers = append(*offers, p) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.connectAndServe(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	var ids []string
	for {
		select {
		case id := <-ran:
			if id == "end" {
				return ids
			}
			ids = append(ids, id)
		case <-time.After(5 * time.Second):
			t.Fatalf("the last command never ran; ran: %v", ids)
		}
	}
}

func open(ch uint32, signedFrames bool) []byte {
	return frame(protocol.TypeOpenChannel, ch, map[string]interface{}{"userId": "u", "permission": "connect", "channelType": "exec", "signedFrames": signedFrames})
}
func run(ch uint32, id string) []byte {
	return frame(protocol.TypeExec, ch, map[string]interface{}{"requestId": id, "command": id, "timeoutMs": 1000})
}

func TestUnsignedCommandsAreRefused(t *testing.T) {
	var offers []*pty.CommandPolicy
	replayed := sign(testKey, run(1, "signed"))
	ids := runAgainstGateway(t, &offers,
		open(9, false), sign(testKey, run(9, "on-unsigned-channel")), // the channel must never exist
		frame(protocol.TypeDirectOffer, 0, map[string]string{"sessionId": "forged"}),
		sign(testKey, open(1, true)),
		run(1, "unsigned"),
		sign(strings.Repeat("ab", 32), run(1, "wrong-key")),
		replayed, replayed,
		sign(testKey, frame(protocol.TypeDirectOffer, 0, map[string]interface{}{
			"sessionId": "s", "userId": "u7", "commandPolicy": map[string]interface{}{"policy": "block", "rules": []map[string]string{{"pattern": "zz-x", "mode": "substring", "category": "blocked"}}},
		})),
		sign(testKey, run(1, "end")),
	)
	if len(ids) != 1 || ids[0] != "signed" {
		t.Fatalf("ran %v, want only the signed command, once", ids)
	}
	if len(offers) != 1 || offers[0] == nil || offers[0].UserID != "u7" || offers[0].Rules[0].Pattern != "zz-x" {
		t.Fatalf("offers = %+v, want one carrying the user's policy", offers)
	}
}

// If the backend is rolled back, updated agents must keep working with it.
func TestOlderGatewayStillWorks(t *testing.T) {
	var offers []*pty.CommandPolicy
	ids := runAgainstGateway(t, &offers, sign(testKey, open(1, false)), run(1, "unsigned"), run(1, "end"))
	if len(ids) != 1 {
		t.Fatalf("ran %v, want the unsigned command", ids)
	}
}
