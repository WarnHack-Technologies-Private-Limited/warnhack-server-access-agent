package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
	"github.com/gorilla/websocket"
)

// Terminals go through an update of the real program. It takes two builds and
// root, because terminals start with su, and must not meet an installed agent:
//
//	go test -c -o handover.test ./cmd/agent      # and two builds with -X …updater.Version=
//	systemd-run --pipe --wait -p PrivateTmp=yes -p TemporaryFileSystem=/run:mode=755 \
//	  -E AGENT_OLD=/…/agent-1 -E AGENT_NEW=/…/agent-2 /…/handover.test -test.run Update -test.v

const testKey = "6b6579206f6620746865207465737420676174657761792e2e2e2e2e2e2e2e2e"

type testGateway struct {
	t        *testing.T
	mu       sync.Mutex
	conn     *websocket.Conn
	versions []string
	frames   []*protocol.Frame
	at       []time.Time // of the connections
}

func (g *testGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/ws/agent" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	up := websocket.Upgrader{}
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	g.mu.Lock()
	g.conn = conn
	g.versions = append(g.versions, r.Header.Get("X-Agent-Version"))
	g.at = append(g.at, time.Now())
	g.mu.Unlock()
	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if f, err := protocol.Decode(raw); err == nil {
			g.mu.Lock()
			g.frames = append(g.frames, &protocol.Frame{Type: f.Type, ChannelID: f.ChannelID, Payload: bytes.Clone(f.Payload)})
			g.mu.Unlock()
		}
	}
}

func (g *testGateway) send(typ byte, channel uint32, payload []byte, signed bool) {
	g.t.Helper()
	frame := protocol.Encode(&protocol.Frame{Type: typ, ChannelID: channel, Payload: payload})
	if signed {
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		now := time.Now().UnixMilli()
		key, _ := hex.DecodeString(testKey)
		mac := hmac.New(sha256.New, key)
		fmt.Fprintf(mac, "%d:%s:%s", now, hex.EncodeToString(nonce), hex.EncodeToString(frame))
		head, _ := json.Marshal(map[string]any{"signature": hex.EncodeToString(mac.Sum(nil)), "timestamp": now, "nonce": hex.EncodeToString(nonce)})
		frame = append(append(binary.BigEndian.AppendUint32(nil, uint32(len(head))), head...), frame...)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.conn.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		g.t.Fatal(err)
	}
}

func (g *testGateway) typed(channel uint32, text string) {
	g.t.Helper()
	g.send(protocol.TypeData, channel, []byte(text), false)
}

func (g *testGateway) count() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.frames) }

// output is what the terminal of a channel printed, from frame number from on.
func (g *testGateway) output(channel uint32, from int) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var b strings.Builder
	for _, f := range g.frames[from:] {
		if f.Type == protocol.TypeData && f.ChannelID == channel {
			b.Write(f.Payload)
		}
	}
	return b.String()
}

func (g *testGateway) has(typ byte, channel uint32, from int, text string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, f := range g.frames[from:] {
		if f.Type == typ && f.ChannelID == channel && bytes.Contains(f.Payload, []byte(text)) {
			return true
		}
	}
	return false
}

func (g *testGateway) connections() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.versions) }

func waitUntil(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

func openFiles(pid int) int {
	entries, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	return len(entries)
}

func TestTerminalsStayOpenDuringAnUpdate(t *testing.T) {
	builds := []string{os.Getenv("AGENT_OLD"), os.Getenv("AGENT_NEW")}
	if builds[0] == "" || builds[1] == "" || os.Geteuid() != 0 {
		t.Skip("needs root and two builds, see the comment at the top")
	}
	g := &testGateway{t: t}
	srv := httptest.NewServer(g)
	defer srv.Close()

	dir := t.TempDir()
	program := filepath.Join(dir, "warnhack-server-agent")
	install := func(build string) {
		raw, err := os.ReadFile(build)
		if err == nil {
			err = os.WriteFile(program+".new", raw, 0755)
		}
		if err == nil {
			err = os.Rename(program+".new", program)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	install(builds[0])
	enc := base64.RawURLEncoding.EncodeToString
	conf, _ := json.Marshal(map[string]any{
		"gatewayUrl": srv.URL, "agentId": "agent_test", "commandSigningKey": testKey, "autoUpdate": false, "metricsIntervalSec": 60,
		"agentToken": enc([]byte("{}")) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(8*time.Hour).Unix()))) + ".x",
	})
	_ = os.WriteFile(filepath.Join(dir, "agent.conf"), conf, 0600)
	logs, _ := os.Create(filepath.Join(dir, "log"))
	agent := osexec.Command(program)
	agent.Env = append(os.Environ(), "CONFIG_PATH="+filepath.Join(dir, "agent.conf"), "KEEP_TERMINALS=true")
	agent.Stdout, agent.Stderr = logs, logs
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	pid := agent.Process.Pid
	defer func() {
		_ = agent.Process.Signal(syscall.SIGTERM)
		_ = agent.Wait()
		if t.Failed() {
			raw, _ := os.ReadFile(logs.Name())
			t.Logf("log of the agent:\n%s", raw)
		}
	}()
	waitUntil(t, "connection", 10*time.Second, func() bool { return g.connections() == 1 })

	open := func(ch uint32) {
		req, _ := json.Marshal(map[string]any{"cols": 100, "rows": 30, "userId": "u1", "serverId": "", "permission": "connect", "channelType": "pty", "signedFrames": true})
		g.send(protocol.TypeOpenChannel, ch, req, true)
		waitUntil(t, "prompt", 15*time.Second, func() bool { return g.output(ch, 0) != "" })
		time.Sleep(700 * time.Millisecond)
	}
	const A, B = 101, 102
	open(A)
	open(B)
	shellPID := func(ch uint32, mark string) string {
		from := g.count()
		g.typed(ch, "echo "+mark+"-$KEPT-$$-end\n")
		re := regexp.MustCompile(mark + `-(\w*-\d+)-end`)
		waitUntil(t, "answer of the shell", 5*time.Second, func() bool { return re.MatchString(g.output(ch, from)) })
		return re.FindStringSubmatch(g.output(ch, from))[1]
	}
	g.typed(A, "export KEPT=yes\n")
	g.typed(B, "export KEPT=too\n")
	beforeA, beforeB := shellPID(A, "first"), shellPID(B, "first")

	files := 0
	for round, build := range []string{builds[1], builds[0], builds[1]} {
		// B counts through the whole update; not a line may be missing.
		start := g.count()
		g.typed(B, fmt.Sprintf("for i in $(seq 1 300); do echo r%d-$i.; sleep 0.01; done\n", round))
		waitUntil(t, "first lines", 5*time.Second, func() bool { return strings.Contains(g.output(B, start), fmt.Sprintf("r%d-40.", round)) })

		n := g.connections()
		install(build)
		began := time.Now()
		_ = syscall.Kill(pid, syscall.SIGUSR2)
		g.typed(A, "") // may or may not arrive, must not break anything
		waitUntil(t, "connection of the new version", 15*time.Second, func() bool { return g.connections() == n+1 })
		g.mu.Lock()
		t.Logf("round %d: version %s is connected after %v", round, g.versions[n], g.at[n].Sub(began).Round(time.Millisecond))
		if g.versions[n] == g.versions[n-1] {
			t.Errorf("still version %s", g.versions[n])
		}
		g.mu.Unlock()

		// SECURITY: the promise to sign commands on this channel is still known.
		from := g.count()
		g.send(protocol.TypeResumeChannel, A, nil, false)
		time.Sleep(400 * time.Millisecond)
		if g.has(protocol.TypeACK, A, from, "replayBytes") {
			t.Fatal("an unsigned command was obeyed after the update")
		}

		resumed := g.count()
		g.send(protocol.TypeResumeChannel, A, nil, true)
		g.send(protocol.TypeResumeChannel, B, nil, true)
		waitUntil(t, "both terminals are back", 5*time.Second, func() bool {
			return g.has(protocol.TypeACK, A, resumed, "replayBytes") && g.has(protocol.TypeACK, B, resumed, "replayBytes")
		})
		waitUntil(t, "the count goes on to its end", 10*time.Second, func() bool { return strings.Contains(g.output(B, resumed), fmt.Sprintf("r%d-300.", round)) })
		// The replay begins somewhere before the update, and all of it is in order from there.
		lines := regexp.MustCompile(fmt.Sprintf(`r%d-(\d+)\.`, round)).FindAllStringSubmatch(g.output(B, resumed), -1)
		for i, l := range lines {
			if want := fmt.Sprint(300 - len(lines) + 1 + i); l[1] != want {
				t.Fatalf("line %s where %s belongs", l[1], want)
			}
		}
		if len(lines) < 260 {
			t.Errorf("only %d lines after the update", len(lines))
		}

		mark := fmt.Sprintf("round%d", round)
		if a, b := shellPID(A, mark), shellPID(B, mark); a != beforeA || b != beforeB {
			t.Errorf("other shells than before: %s and %s, were %s and %s", a, b, beforeA, beforeB)
		}
		cmd := fmt.Sprintf("true audit-%d", round)
		g.typed(A, cmd+"\n")
		waitUntil(t, "the command is on record", 5*time.Second, func() bool { return g.has(protocol.TypeCommandEvent, A, from, cmd) })

		if n := openFiles(pid); files != 0 && n > files {
			t.Errorf("open files grow with each update: %d, then %d", files, n)
		} else {
			files = n
		}
	}

	size, _ := json.Marshal(map[string]int{"cols": 77, "rows": 21})
	from := g.count()
	g.send(protocol.TypeResize, A, size, false)
	time.Sleep(100 * time.Millisecond)
	g.typed(A, "stty size\n")
	waitUntil(t, "the new size", 5*time.Second, func() bool { return strings.Contains(g.output(A, from), "21 77") })

	from = g.count()
	g.typed(A, "env | grep -c WARNHACK_HANDOVER; exit\n")
	waitUntil(t, "the end of the shell is told", 5*time.Second, func() bool { return g.has(protocol.TypeCloseChannel, A, from, "") })
	from = g.count()
	g.send(protocol.TypeCloseChannel, B, nil, true)
	waitUntil(t, "no process is left", 8*time.Second, func() bool {
		raw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
		return len(strings.Fields(string(raw))) == 0
	})
	raw, _ := os.ReadFile(logs.Name())
	if bytes.Contains(raw, []byte("level=ERROR msg=\"Could not")) || bytes.Contains(raw, []byte("panic")) {
		t.Error("the agent reports problems")
	}
}
