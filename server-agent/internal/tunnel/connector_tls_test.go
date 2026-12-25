package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/gorilla/websocket"
)

// A client certificate that could not be loaded also dropped the pinned
// certificate of the gateway, with one line in the log.
func TestPinHoldsWithoutAClientCertificate(t *testing.T) {
	reached := make(chan struct{}, 8)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if conn, err := upgrader.Upgrade(w, r, nil); err == nil {
			reached <- struct{}{}
			conn.Close()
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(srv.Certificate().Raw)
	right := strings.ToUpper(hex.EncodeToString(digest[:]))

	for pin, connects := range map[string]bool{"": true, right: true, strings.Repeat("0", 64): false, "abc": false} {
		c := NewConnector(&config.Config{
			GatewayURL: srv.URL, AgentID: "a", GatewayCertFingerprint: pin, CACertPath: ca,
			ClientCertPath: filepath.Join(dir, "missing.pem"), ClientKeyPath: filepath.Join(dir, "missing-key.pem"),
		}, &recorder{}, nil)
		err := c.connectAndServe(context.Background())
		select {
		case <-reached:
			if !connects {
				t.Errorf("pin %q: connected", pin)
			}
		default:
			if connects {
				t.Errorf("pin %q: %v", pin, err)
			}
		}
	}
}

// A signing key that could not be read meant that no signature was needed.
func TestUnreadableSigningKeyRefusesCommands(t *testing.T) {
	c := NewConnector(&config.Config{AgentID: "a", CommandSigningKey: "not hex"}, &recorder{}, nil)
	if c.verifier == nil || !c.mustBeSigned(&protocol.Frame{Type: protocol.TypeOpenChannel}) {
		t.Fatal("commands are obeyed without a signature")
	}
}
