package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/gorilla/websocket"
)

const (
	asAgent     = "WARNHACK_TEST_AS_AGENT"
	inNamespace = "WARNHACK_TEST_NAMESPACE"
)

// The test program can stand in for the agent.
func TestMain(m *testing.M) {
	if os.Getenv(asAgent) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// `--status` and `--register` refused to work while the agent was running, so that
// installing again over a running agent stopped half way.
func TestStatusAndRegisterWhileTheAgentRuns(t *testing.T) {
	if os.Getenv(inNamespace) == "" { // uid 0 and a /run of our own
		cmd := osexec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), inNamespace+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		if !strings.Contains(string(out), "=== RUN") || strings.Contains(string(out), "--- SKIP") {
			t.Skipf("no private mount namespace here: %v %s", err, out)
		}
		t.Logf("%s", out)
		if err != nil {
			t.Fail()
		}
		return
	}
	if err := syscall.Mount("tmpfs", "/run", "tmpfs", 0, ""); err != nil {
		t.Skipf("cannot mount: %v", err)
	}

	var connections, registrations atomic.Int32
	dropped := make(chan struct{}, 1)
	upgrader := websocket.Upgrader{}
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws/agent":
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			connections.Add(1)
			for err == nil {
				_, _, err = conn.ReadMessage()
			}
			dropped <- struct{}{}
		case "/api/agent/register":
			registrations.Add(1)
			fmt.Fprint(w, `{"success":true,"data":{"agentId":"agent_new","agentToken":"t2"}}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer gateway.Close()

	dir := t.TempDir()
	program := filepath.Join(dir, "warnhack-server-agent")
	if err := os.Symlink(os.Args[0], program); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "agent.conf")
	settings := fmt.Sprintf(`{"agentId":"agent_old","agentToken":"t1","gatewayUrl":%q,"maxChannels":10,"maxPerUser":5}`, gateway.URL)
	if err := os.WriteFile(conf, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	command := func(env []string, args ...string) *osexec.Cmd {
		cmd := osexec.Command(program, args...)
		// Nothing in here may reach the internet: the proxy does not exist.
		cmd.Env = append([]string{asAgent + "=1", "CONFIG_PATH=" + conf, "PATH=" + os.Getenv("PATH"), "TMPDIR=" + dir,
			"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1"}, env...)
		return cmd
	}

	agent := command([]string{"RUN_AS_USER=deploy"})
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = agent.Process.Kill(); _ = agent.Wait() }()
	for end := time.Now().Add(10 * time.Second); connections.Load() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the agent did not connect")
		}
	}

	out, err := command(nil, "--status").CombinedOutput()
	if err != nil {
		t.Errorf("--status: %v", err)
	}
	for _, want := range []string{"agent_old", fmt.Sprintf("process %d", agent.Process.Pid), "deploy (environment)", "5 (saved)"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("--status does not say %q:\n%s", want, out)
		}
	}

	if out, err := command([]string{"INSTALL_TOKEN=x"}, "--register").CombinedOutput(); err != nil || registrations.Load() != 1 {
		t.Errorf("--register: %v\n%s", err, out)
	}
	if out, _ := command(nil, "--status").CombinedOutput(); !strings.Contains(string(out), "agent_new") {
		t.Errorf("the new registration was not saved:\n%s", out)
	}

	select {
	case <-dropped:
		t.Error("the running agent lost its connection")
	case <-time.After(300 * time.Millisecond):
	}
	if runningAgent() != agent.Process.Pid {
		t.Error("the process number of the running agent is gone")
	}
	// A second one is still refused.
	if out, err := command(nil).CombinedOutput(); err == nil || !strings.Contains(string(out), "already running") {
		t.Errorf("a second agent started: %v\n%s", err, out)
	}
}

func TestUserLimit(t *testing.T) {
	for set, want := range map[int]int{0: 3, -1: 3, 1: 1, 7: 7} {
		if got := (&config.Config{MaxPerUser: set}).UserLimit(); got != want {
			t.Errorf("MAX_PER_USER=%d allows %d, want %d", set, got, want)
		}
	}
}
