package ssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/auth"
	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// sshServer is a small SSH server on this machine: SFTP on the real filesystem,
// exec through sh, and a "shell" that does what the test says.
func sshServer(t *testing.T, shell func(ch gossh.Channel), wrap func(net.Conn) net.Conn) *auth.SSHConfig {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &gossh.ServerConfig{PasswordCallback: func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			if wrap != nil {
				raw = wrap(raw)
			}
			go serveSSH(raw, cfg, shell)
		}
	}()
	return &auth.SSHConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Username: "u", Password: "p"}
}

func serveSSH(raw net.Conn, cfg *gossh.ServerConfig, shell func(gossh.Channel)) {
	_, chans, reqs, err := gossh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	go gossh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range requests {
				_ = r.Reply(true, nil)
				switch r.Type {
				case "shell":
					go shell(ch)
				case "exec":
					cmd := exec.Command("sh", "-c", string(r.Payload[4:]))
					status := uint32(0)
					if cmd.Run() != nil {
						status = 1
					}
					exitWith(ch, status)
				case "subsystem":
					go func() {
						if s, err := sftp.NewServer(ch); err == nil {
							_ = s.Serve()
							ch.Close()
						}
					}()
				}
			}
		}()
	}
}

func exitWith(ch gossh.Channel, status uint32) {
	_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ S uint32 }{status}))
	ch.Close()
}

func TestShellExitIsToldFromALostConnection(t *testing.T) {
	for name, want := range map[string]bool{"exit 0": true, "exit 3": true, "lost": false} {
		t.Run(name, func(t *testing.T) {
			server := make(chan net.Conn, 1)
			keep := func(c net.Conn) net.Conn { server <- c; return c }
			cfg := sshServer(t, func(ch gossh.Channel) {
				_, _ = ch.Write(bytes.Repeat([]byte("x"), 100_000))
				_, _ = ch.Write([]byte("bye"))
				switch name {
				case "exit 0":
					exitWith(ch, 0)
				case "exit 3":
					exitWith(ch, 3)
				default:
					time.Sleep(50 * time.Millisecond)
					(<-server).Close()
				}
			}, keep)
			var out bytes.Buffer
			closed := make(chan bool, 4)
			if _, err := Connect(cfg, "", func(b []byte) { out.Write(b) }, func(exited bool) { closed <- exited }); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-closed:
				if got != want {
					t.Errorf("shellExited = %v", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("onClose not called")
			}
			if want && !strings.HasSuffix(out.String(), "bye") {
				t.Errorf("the last output was cut off after %d bytes", out.Len())
			}
			time.Sleep(50 * time.Millisecond)
			if len(closed) > 0 {
				t.Error("onClose called twice")
			}
		})
	}
}

// Input to a program that does not read fills the SSH window. Closing the
// session has to work all the same.
func TestCloseWhileInputIsStuck(t *testing.T) {
	cfg := sshServer(t, func(gossh.Channel) {}, nil) // never reads
	b, err := Connect(cfg, "", func([]byte) {}, func(bool) {})
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() { written <- b.Write(make([]byte, 8<<20)) }()
	time.Sleep(200 * time.Millisecond)
	done := make(chan struct{})
	go func() { _ = b.Resize(100, 30); b.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close waits for the stuck write")
	}
	select {
	case err := <-written:
		if err == nil {
			t.Error("the write claims to have succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the write is still stuck")
	}
}

// fileHandler connects a FileHandler to a browser socket the test reads.
func fileHandler(t *testing.T) (*FileHandler, *websocket.Conn) {
	t.Helper()
	cfg := sshServer(t, func(gossh.Channel) {}, nil)
	client, err := gossh.Dial("tcp", net.JoinHostPort(cfg.Host, itoa(cfg.Port)), &gossh.ClientConfig{
		User: "u", Auth: []gossh.AuthMethod{gossh.Password("p")}, HostKeyCallback: gossh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	handlers := make(chan *FileHandler, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		h, err := NewFileHandler(client, conn)
		if err != nil {
			t.Error(err)
		}
		handlers <- h
	}))
	t.Cleanup(srv.Close)
	browser, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { browser.Close() })
	return <-handlers, browser
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func frame(typ byte, payload []byte) []byte {
	b := append([]byte{typ}, 0, 0, 0, 1)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...)
}

func chunk(offset, total int, path, data string) []byte {
	b := make([]byte, 16)
	copy(b, "req")
	b = binary.BigEndian.AppendUint64(b, uint64(offset))
	b = binary.BigEndian.AppendUint64(b, uint64(total))
	if offset == 0 {
		b = binary.BigEndian.AppendUint16(b, uint16(len(path)))
		b = append(b, path...)
	}
	return frame(0x14, append(b, data...))
}

type reply struct {
	Complete bool   `json:"complete"`
	Error    string `json:"error"`
}

func next(t *testing.T, c *websocket.Conn) (byte, reply) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, msg, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var r reply
	_ = json.Unmarshal(msg[9:], &r)
	return msg[0], r
}

func TestSFTPUpload(t *testing.T) {
	h, browser := fileHandler(t)
	dir := t.TempDir()
	names := func() (out []string) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return
	}

	// An existing file keeps its mode and inode, also with an awkward name.
	old := filepath.Join(dir, "it's..old")
	_ = os.WriteFile(old, []byte("previous content"), 0640)
	before, _ := os.Stat(old)
	h.HandleFrame(chunk(0, 6, old, "abc"))
	if _, r := next(t, browser); r.Complete || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(old); string(b) != "previous content" {
		t.Fatalf("the target changed before the upload was complete: %q", b)
	}
	h.HandleFrame(chunk(3, 6, "", "def"))
	if _, r := next(t, browser); !r.Complete || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	after, _ := os.Stat(old)
	if b, _ := os.ReadFile(old); string(b) != "abcdef" || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Fatalf("got %q, mode %v", b, after.Mode())
	}

	// A new file, and an empty one.
	h.HandleFrame(chunk(0, 3, filepath.Join(dir, "sub", "new"), "xyz"))
	if _, r := next(t, browser); !r.Complete || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	h.HandleFrame(chunk(0, 0, filepath.Join(dir, "sub", "empty"), ""))
	if _, r := next(t, browser); !r.Complete || r.Error != "" {
		t.Fatalf("%+v", r)
	}

	// An interrupted upload leaves the original alone.
	h.HandleFrame(chunk(0, 6, old, "123"))
	next(t, browser)
	h.Close()
	if b, _ := os.ReadFile(old); string(b) != "abcdef" {
		t.Fatalf("interrupted upload destroyed the file: %q", b)
	}
	if got := strings.Join(names(), " "); got != "it's..old sub" {
		t.Fatalf("left behind: %s", got)
	}
}

// Writes fail, as on a server with a full disk.
func TestSFTPUploadReportsWriteErrors(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip(err)
	}
	h, browser := fileHandler(t)
	f, err := h.sftp.OpenFile("/dev/full", os.O_WRONLY)
	if err != nil {
		t.Skip(err)
	}
	h.uploads.Store("req", &uploadState{file: f, spool: filepath.Join(t.TempDir(), "none"), target: "/x", written: 3, total: 10})
	h.HandleFrame(chunk(3, 10, "", "data"))
	if _, r := next(t, browser); !r.Complete || r.Error == "" {
		t.Fatalf("a failed upload was reported as successful: %+v", r)
	}
}

func TestMalformedFileFrameIsDropped(t *testing.T) {
	h, _ := fileHandler(t)
	f := frame(0x14, make([]byte, 40))
	h.HandleFrame(f[:20])
	h.HandleFrame(append([]byte{0x14, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff}, 1, 2, 3))
}

func TestSFTPDownload(t *testing.T) {
	h, browser := fileHandler(t)
	path := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(path, []byte("hello"), 0644)
	req, _ := json.Marshal(map[string]string{"path": path, "requestId": "r"})
	h.HandleFrame(frame(0x12, req))
	if typ, _ := next(t, browser); typ != 0x13 {
		t.Fatalf("frame 0x%02x", typ)
	}
}
