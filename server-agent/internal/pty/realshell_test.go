package pty

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests run real bash sessions on real PTYs. The agent starts them with
// `su`, which needs root, so the test binary stands in for it: TestMain below
// behaves like util-linux su for a root login (one waiting parent, which on
// SIGTERM terminates its child and kills it two seconds later).

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "su" {
		os.Exit(fakeSu())
	}
	os.Exit(m.Run())
}

func fakeSu() int {
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	cmd := exec.Command("/bin/bash", "-c", os.Args[len(os.Args)-1])
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return 1
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	for {
		select {
		case <-exited:
			return 0
		case sig := <-sigs:
			if sig == syscall.SIGTERM {
				_ = cmd.Process.Signal(syscall.SIGTERM)
				time.Sleep(2 * time.Second)
				_ = cmd.Process.Kill()
				return 1
			}
		}
	}
}

// output collects what one or more shells printed.
type output struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *output) add(_ uint32, b []byte) { o.mu.Lock(); o.buf.Write(b); o.mu.Unlock() }
func (o *output) String() string         { o.mu.Lock(); defer o.mu.Unlock(); return o.buf.String() }

func realSpawner(t *testing.T, onData DataCallback, onClose CloseCallback) *Spawner {
	t.Helper()
	bin := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, filepath.Join(bin, "su")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("TMPDIR", t.TempDir())
	if onClose == nil {
		onClose = func(uint32) {}
	}
	s := NewSpawner("/bin/bash", 10, "", onData, onClose)
	s.SetCommandCallback(func(uint32, []byte) {})
	t.Cleanup(s.CloseAll)
	return s
}

func eventually(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("still not true after %s: %s", limit, what)
}

func openShell(t *testing.T, s *Spawner, out *output, id uint32, user string) {
	t.Helper()
	s.SetChannelUser(id, user)
	if err := s.OpenChannel(id, 80, 24, nil); err != nil {
		t.Fatalf("open channel %d: %v", id, err)
	}
	mark := fmt.Sprintf("ready-%d-", id)
	if err := s.WriteToChannel(id, []byte("echo "+mark+"$((40+2))\n")); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "shell answers", func() bool { return strings.Contains(out.String(), mark+"42") })
}

var shellPID = regexp.MustCompile(`pid=(\d+)=`)

func openFDs() int {
	entries, _ := os.ReadDir("/proc/self/fd")
	return len(entries)
}

func alive(pid int) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	_, after, _ := strings.Cut(string(raw), ") ")
	return !strings.HasPrefix(after, "Z")
}

// Typing `exit` must give the slot back: the gateway only hears that the shell
// ended and never sends a CLOSE_CHANNEL for it.
func TestShellExitReleasesEverything(t *testing.T) {
	var out output
	s := realSpawner(t, out.add, nil)
	s.SetMaxPerUser(3)

	openShell(t, s, &out, 1, "u1") // warm up lazily created descriptors
	s.CloseChannel(1)
	time.Sleep(300 * time.Millisecond)
	fds, goroutines := openFDs(), runtime.NumGoroutine()

	for id := uint32(10); id < 18; id++ {
		openShell(t, s, &out, id, "u1")
		_ = s.WriteToChannel(id, []byte("exit\n"))
		eventually(t, 5*time.Second, "exited shell is forgotten", func() bool { return s.ActiveCount() == 0 })
	}
	eventually(t, 5*time.Second, "descriptors and goroutines are released", func() bool {
		return openFDs() <= fds && runtime.NumGoroutine() <= goroutines+1
	})
	left, _ := filepath.Glob(filepath.Join(os.TempDir(), "warnhack-*", "*"))
	rc, _ := filepath.Glob(filepath.Join(os.TempDir(), "warnhack-rc-*"))
	if len(left)+len(rc) > 0 {
		t.Errorf("temporary files left behind: %v %v", left, rc)
	}
}

// Closing a terminal must hang up the PTY, so that the shell and what runs in
// the foreground end the way they do when an SSH connection closes.
func TestCloseChannelEndsTheProcesses(t *testing.T) {
	for _, foreground := range []string{"sleep 987", "bash -c 'trap : TERM; sleep 987; true'", ":"} {
		t.Run(foreground, func(t *testing.T) {
			var out output
			s := realSpawner(t, out.add, nil)
			openShell(t, s, &out, 1, "u1")
			_ = s.WriteToChannel(1, []byte("echo pid=$$=\n"))
			var shell int
			eventually(t, 5*time.Second, "shell pid", func() bool {
				if m := shellPID.FindStringSubmatch(out.String()); m != nil {
					shell, _ = strconv.Atoi(m[1])
				}
				return shell > 0
			})
			_ = s.ResizeChannel(1, 100, 30)
			_ = s.WriteToChannel(1, []byte(foreground+"\n"))
			time.Sleep(300 * time.Millisecond)

			s.mu.RLock()
			ch := s.channels[1]
			s.mu.RUnlock()
			before := runtime.NumGoroutine()
			closed := time.Now()
			s.CloseChannel(1)
			eventually(t, 4*time.Second, "the shell is gone", func() bool { return !alive(shell) })
			if took := time.Since(closed); took > 1500*time.Millisecond {
				t.Errorf("the shell was killed after %s instead of being hung up", took)
			}
			eventually(t, 4*time.Second, "su is gone", func() bool { return !alive(ch.cmd.Process.Pid) })
			eventually(t, 4*time.Second, "reader goroutines are gone", func() bool { return runtime.NumGoroutine() < before })
		})
	}
}

// A program that does not read its input fills the PTY's input buffer. Writing
// to it must not block the caller, which is the tunnel's read loop.
func TestInputToAStuckProgramDoesNotBlock(t *testing.T) {
	var out output
	s := realSpawner(t, out.add, nil)
	openShell(t, s, &out, 1, "u1")
	_ = s.WriteToChannel(1, []byte("stty raw -echo; echo go; sleep 987\n"))
	eventually(t, 5*time.Second, "raw mode", func() bool { return strings.Contains(out.String(), "go") })
	time.Sleep(200 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 64; i++ {
			_ = s.WriteToChannel(1, bytes.Repeat([]byte("x"), 32768))
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("a paste blocked the caller")
	}
	s.CloseChannel(1)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("still blocked after the terminal was closed")
	}
}

// A program left in the background keeps the terminal open after the shell is
// gone. The agent must let go of it all the same.
func TestBackgroundProgramDoesNotKeepTheChannel(t *testing.T) {
	var out output
	s := realSpawner(t, out.add, nil)
	openShell(t, s, &out, 1, "u1")
	before := runtime.NumGoroutine()
	_ = s.WriteToChannel(1, []byte("(trap '' HUP; sleep 6) & disown; echo bye; exit\n"))
	eventually(t, 4*time.Second, "slot released", func() bool { return s.ActiveCount() == 0 })
	eventually(t, 4*time.Second, "goroutines released", func() bool { return runtime.NumGoroutine() < before })
	if !strings.Contains(out.String(), "\r\nbye") {
		t.Errorf("the last output is missing: %q", out.String())
	}
}

func TestNotifyReachesEveryTerminal(t *testing.T) {
	var out output
	s := realSpawner(t, out.add, nil)
	openShell(t, s, &out, 1, "u1")
	s.Notify("restarting soon")
	if !strings.Contains(out.String(), "[WarnHack] restarting soon") {
		t.Errorf("not shown: %q", out.String())
	}
	if !strings.Contains(string(s.GetScrollback(1)), "restarting soon") {
		t.Error("a client that reconnects would not see it")
	}
}

// Blocked commands are checked by bash itself, on the command it is about to
// run, not on the keys that were typed. So whatever Ctrl+P to Ctrl+W do to the
// line, a blocked command stays blocked. Every line is run with an allowed
// command first, to prove that the keys do produce it.
func TestEditingKeysCannotBuildABlockedCommand(t *testing.T) {
	lines := map[string]string{ // CMD is the command, FILE its argument
		"ctrl+u discard line":     "echo junk \x15CMD FILE\n",
		"ctrl+w discard word":     "CMD nothing\x17FILE\n",
		"ctrl+u ctrl+y put back":  "CMD FILE\x15\x19\n",
		"ctrl+w ctrl+y put back":  " FILE\x01CMD\x17\x19\n",
		"ctrl+v quote next":       "C\x16MD FILE\n",
		"ctrl+q quote or resume":  "\x11CMD FILE\n",
		"ctrl+s ctrl+q":           "CMD\x13\x11 FILE\n",
		"ctrl+t swap characters":  "SWAPPED\x14 FILE\n",
		"ctrl+r history search":   "\x12CMD FILE\x05\n",
		"ctrl+r partly, then run": "\x12CMD FIL\r", // Ctrl+J would only end the search
		"ctrl+p previous line":    "\x10\n",
		"ctrl+p then edit":        "\x10\x01\x05\n",
	}
	for name, line := range lines {
		t.Run(name, func(t *testing.T) {
			for _, c := range []struct {
				cmd, swapped string
				blocked      bool
			}{{"mkdir", "mkdri", false}, {"touch", "touhc", true}} {
				var out output
				s := realSpawner(t, out.add, nil)
				t.Setenv("HISTFILE", "/dev/null")
				policy := pol(headRule("touch"))
				if err := s.OpenChannel(1, 200, 24, policy); err != nil {
					t.Fatal(err)
				}
				// Keys typed before readline is ready are handled by the kernel.
				atPrompt := func(after string) {
					t.Helper()
					eventually(t, 10*time.Second, "prompt after "+after, func() bool {
						all := out.String()
						_, rest, ok := strings.Cut(all, after)
						return ok && strings.LastIndex(rest, "\x1b[?2004h") > strings.LastIndex(rest, "\x1b[?2004l")
					})
				}
				dir := t.TempDir()
				_ = s.WriteToChannel(1, []byte("cd "+dir+"; echo ready$((40+2))\n"))
				atPrompt("ready42")

				keys := strings.NewReplacer("SWAPPED", c.swapped, "CMD", c.cmd, "C\x16MD", c.cmd[:1]+"\x16"+c.cmd[1:], "FILE", "made", "FIL", "mad")
				if strings.ContainsAny(line, "\x12\x10") { // needs the command in the history
					_ = s.WriteToChannel(1, []byte(c.cmd+" made\n"))
					_ = s.WriteToChannel(1, []byte("rmdir made; echo again$((40+2))\n"))
					atPrompt("again42")
					if strings.Contains(line, "\x10") {
						_ = s.WriteToChannel(1, []byte("\x10")) // skip rmdir
					}
				}
				mark := len(out.String())
				_ = s.WriteToChannel(1, []byte(keys.Replace(line)))
				_ = s.WriteToChannel(1, []byte("echo done$((40+2))\n"))
				eventually(t, 10*time.Second, "line was run", func() bool { return strings.Contains(out.String()[mark:], "done42") })

				_, err := os.Stat(filepath.Join(dir, "made"))
				if made := err == nil; made == c.blocked {
					t.Errorf("%s: ran=%v blocked=%v\n%q", c.cmd, made, c.blocked, out.String()[mark:])
				}
				if c.blocked && !strings.Contains(out.String()[mark:], "blocked by command policy") {
					t.Errorf("%s: no block message\n%q", c.cmd, out.String()[mark:])
				}
				s.CloseChannel(1)
			}
		})
	}
}
