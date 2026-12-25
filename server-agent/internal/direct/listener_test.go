package direct

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
)

type nopHandler struct{ exited chan struct{} }

func (nopHandler) OpenChannel(uint32, int, int, *pty.CommandPolicy) error { return nil }
func (nopHandler) WriteToChannel(uint32, []byte) error                    { return nil }
func (nopHandler) ResizeChannel(uint32, int, int) error                   { return nil }
func (nopHandler) CloseChannel(uint32)                                    {}
func (h nopHandler) ChannelExited(uint32) <-chan struct{}                 { return h.exited }
func (nopHandler) ActiveCount() int                                       { return 0 }
func (nopHandler) RegisterChannelOutput(uint32, func(uint32, []byte))     {}
func (nopHandler) UnregisterChannelOutput(uint32)                         {}

func writeCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
	return certPath, keyPath
}

// Open sessions used to keep their handshake slot, so a few open terminals
// made the agent turn every further direct connection away.
func TestOpenSessionsDoNotUseHandshakeSlots(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"success":true}`)
	}))
	defer backend.Close()
	cert, key := writeCert(t)
	l := NewListener(&config.Config{GatewayURL: backend.URL, MaxChannels: 100, ClientCertPath: cert, ClientKeyPath: key}, nopHandler{})
	port, _, err := l.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Stop()

	for i := 0; i < maxPendingHandshakes+5; i++ {
		id := fmt.Sprintf("s%d", i)
		l.AddPendingSession(id, "tok", 30, nil)
		conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
		defer conn.Close()
		auth, _ := json.Marshal(map[string]string{"sessionId": id, "directToken": "tok"})
		_, _ = conn.Write(protocol.Encode(&protocol.Frame{Type: protocol.TypeDirectAuth, Payload: auth}))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		head := make([]byte, protocol.HeaderSize)
		if _, err := io.ReadFull(conn, head); err != nil || head[0] != protocol.TypeACK {
			t.Fatalf("session %d refused: type=0x%02x err=%v", i, head[0], err)
		}
	}
	if n := l.pendingHandshakes.Load(); n != 0 {
		t.Fatalf("%d handshake slots still held", n)
	}
}

// Typing `exit` ends the shell; the client has to hear about it.
func TestSessionEndsWithItsShell(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"success":true}`)
	}))
	defer backend.Close()
	cert, key := writeCert(t)
	h := nopHandler{exited: make(chan struct{})}
	l := NewListener(&config.Config{GatewayURL: backend.URL, MaxChannels: 100, ClientCertPath: cert, ClientKeyPath: key}, h)
	port, _, err := l.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Stop()
	l.AddPendingSession("s", "tok", 30, nil)
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth, _ := json.Marshal(map[string]string{"sessionId": "s", "directToken": "tok"})
	_, _ = conn.Write(protocol.Encode(&protocol.Frame{Type: protocol.TypeDirectAuth, Payload: auth}))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	head := make([]byte, protocol.HeaderSize)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != protocol.TypeACK {
		t.Fatalf("no ACK: 0x%02x %v", head[0], err)
	}
	if _, err := io.CopyN(io.Discard, conn, int64(head[8])); err != nil {
		t.Fatal(err)
	}
	close(h.exited)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != protocol.TypeCloseChannel {
		t.Fatalf("want CLOSE_CHANNEL, got 0x%02x %v", head[0], err)
	}
}
