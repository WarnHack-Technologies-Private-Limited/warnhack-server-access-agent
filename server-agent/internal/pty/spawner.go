// Package pty spawns and manages PTY sessions for terminal channels.
// Each channel gets its own PTY with an independent process.
//
// PRIVILEGE MODEL:
//   - Agent runs as root (required for su/login shell spawning)
//   - Each PTY is spawned as a real system user via "login" shell
//   - If RunAsUser is configured, PTY drops to that user via SysProcAttr
//   - This gives full SSH-like access: sudo, ping, capabilities all work
package pty

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/creack/pty"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/runtimedir"
)

// CommandCallback is called when the shell hook captures a command.
// payload is the JSON-encoded CommandEventPayload.
type CommandCallback func(channelID uint32, payload []byte)

// DataCallback is called when a PTY produces output data.
type DataCallback func(channelID uint32, data []byte)

// CloseCallback is called when a PTY process exits.
type CloseCallback func(channelID uint32)

// Spawner manages multiple PTY channels.
type Spawner struct {
	shell       string
	maxChannels int
	runAsUser   string // If set, PTY processes run as this system user (full SSH-like access)
	onData      DataCallback
	onClose     CloseCallback
	onCommand   CommandCallback // optional: command audit hook
	channels    map[uint32]*channel
	mu          sync.RWMutex

	// Per-user session limits
	maxPerUser     int               // Max channels per user (0 = no per-user limit)
	channelUser    map[uint32]string // channelID → userID
	channelSession map[uint32]string // channelID → sessionID; direct and relay sessions only
	userChannels   map[string]int    // userID → active channel count
	userMu         sync.Mutex

	// Per-channel output overrides for direct sessions.
	// When a channel has an override, PTY output goes to the override
	// callback instead of the default onData. This allows direct-session
	// channels to route output over the TLS connection instead of the
	// gateway WebSocket tunnel.
	channelOutputOverrides map[uint32]func(uint32, []byte)
	overrideMu             sync.RWMutex

	// Idle timeout: close PTY if no data written for this duration.
	// Zero means no timeout.
	idleTimeout time.Duration

	handingOver bool // see handover.go; guarded by mu
}

// scrollbackSize is what a resumed terminal shows of the time before.
const scrollbackSize = 64 * 1024

type channel struct {
	ptyFile    *os.File
	proc       *os.Process
	input      inputQueue
	readDone   chan struct{} // closed when readLoop has returned
	exited     chan struct{} // closed when the shell is gone and its output was read
	lastActive time.Time     // last time data was written to this channel
	// detachedAt is set when the gateway tunnel drops and cleared when the
	// gateway resumes the channel. A detached channel is a shell nobody is
	// attached to; it is the first to go when the user hits maxPerUser.
	detachedAt time.Time
	activeMu   sync.Mutex

	// Scrollback ring buffer for session resume — stores last N bytes of PTY output
	// so reconnecting clients can see what they missed.
	scrollback     []byte
	scrollbackPos  int  // write position in ring buffer
	scrollbackFull bool // true once the buffer has wrapped around
	scrollbackMu   sync.Mutex

	rcScriptPath string // temp RC script file, cleaned up on close

	// Live-terminal command policy file. Bash-sourceable rules +
	// grants that the shell trap re-reads before every command; rewritten by
	// POLICY_UPDATE so rule edits and approval grants reach open sessions.
	policyPath string
	policyUser string // see CommandPolicy.UserID

	// Command-audit FIFO. The shell hook writes structured command
	// records to this pipe; the agent reads them and emits COMMAND_EVENT frames.
	cmdPipePath string
	cmdPipeFile *os.File
	auditDone   chan struct{} // closed when commandReadLoop has returned
	auditRest   string        // a record that has not arrived completely
	// attached is closed when the gateway takes back a channel that went
	// through an update. Nil for a channel opened by this version.
	attached     chan struct{}
	attachedOnce sync.Once
}

// NewSpawner creates a new PTY spawner.
func NewSpawner(shell string, maxChannels int, runAsUser string, onData DataCallback, onClose CloseCallback) *Spawner {
	s := &Spawner{
		shell:                  shell,
		maxChannels:            maxChannels,
		runAsUser:              runAsUser,
		onData:                 onData,
		onClose:                onClose,
		channels:               make(map[uint32]*channel),
		channelOutputOverrides: make(map[uint32]func(uint32, []byte)),
		idleTimeout:            2 * time.Hour, // 2 hours — sessions must stay open at least 2h
		maxPerUser:             3,             // Default: 3 sessions per user
		channelUser:            make(map[uint32]string),
		channelSession:         make(map[uint32]string),
		userChannels:           make(map[string]int),
	}

	// Start idle reaper goroutine
	go s.idleReaper()

	return s
}

// CommandPolicy is the live-terminal command policy sent by the gateway in
// OPEN_CHANNEL. When Policy is "block", the shell wrapper refuses any command
// matching a "blocked" rule before it executes (bash DEBUG trap + extdebug,
// The policy is written to a per-session file that the trap re-reads
// before every command, so POLICY_UPDATE frames apply to open sessions.
type CommandPolicy struct {
	Policy    string        `json:"policy"`
	Blocklist []string      `json:"blocklist"` // legacy: flat patterns, substring-matched
	Rules     []PolicyRule  `json:"rules"`
	Grants    []PolicyGrant `json:"grants"`
	// UserID is whose session this is, so policy updates reach Local terminals,
	// which do not count towards the per-user limit.
	UserID string `json:"-"`
}

// PolicyRule is one command policy pattern.
type PolicyRule struct {
	Pattern  string `json:"pattern"`
	Mode     string `json:"mode"`     // "substring" | "command-head"
	Category string `json:"category"` // "blocked" | "dangerous" | "allowed"
}

// PolicyGrant is a time-boxed, per-user exception for one exact command,
// approved by an org approver.
type PolicyGrant struct {
	Command   string `json:"command"`
	ExpiresAt int64  `json:"expiresAt"` // unix epoch ms
}

// OpenChannel spawns a new PTY for the given channel.
// The PTY runs as the configured runAsUser (or "root" if not set),
// giving full SSH-like access with sudo, capabilities, etc.
func (s *Spawner) OpenChannel(channelID uint32, cols, rows int, policy *CommandPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.handingOver {
		return ErrHandingOver
	}

	if len(s.channels) >= s.maxChannels {
		return fmt.Errorf("max channels reached (%d)", s.maxChannels)
	}

	if _, exists := s.channels[channelID]; exists {
		return fmt.Errorf("channel %d already exists", channelID)
	}

	// Per-user limit check. Shells orphaned by a tunnel drop (gateway restart,
	// network loss) still count against the limit, so evict the oldest of the
	// user's detached shells before refusing a new one.
	s.userMu.Lock()
	userID := s.channelUser[channelID]
	if userID != "" && s.maxPerUser > 0 {
		if s.userChannels[userID] >= s.maxPerUser {
			s.userMu.Unlock()
			if !s.evictDetachedLocked(userID) {
				return fmt.Errorf("per-user session limit reached (%d) for user %s", s.maxPerUser, userID)
			}
			s.userMu.Lock()
			if s.userChannels[userID] >= s.maxPerUser {
				s.userMu.Unlock()
				return fmt.Errorf("per-user session limit reached (%d) for user %s", s.maxPerUser, userID)
			}
		}
		s.userChannels[userID]++
	}
	s.userMu.Unlock()

	var cmd *exec.Cmd

	targetUser := s.runAsUser
	if targetUser == "" {
		// Default to root if no runAsUser configured — the user gets
		// whatever the server's SSH user would give them
		targetUser = "root"
	}

	// Set up the command-audit FIFO BEFORE building the rcfile, so the
	// pipe path can be embedded directly INTO the rcfile. It must NOT be passed via
	// the environment: `su -` starts a clean login shell and strips custom env vars
	// (this is why the earlier WARNHACK_CMD_PIPE env-var approach never fired).
	var cmdPipePath string
	var cmdPipeFile *os.File
	if s.onCommand != nil {
		if p, f, perr := s.setupCommandPipe(channelID, targetUser); perr != nil {
			slog.Warn("Command audit pipe setup failed", "channelId", channelID, "error", perr)
		} else {
			cmdPipePath = p
			cmdPipeFile = f
		}
	}

	// Live-terminal command policy: write the per-session policy file
	// BEFORE building the rcfile, so its path can be embedded in the rcfile (like
	// the audit pipe — `su -` strips custom env vars). The trap re-reads this file
	// before every command, so POLICY_UPDATE rewrites apply to open sessions.
	var policyPath string
	if policy != nil && policy.Policy == "block" {
		if p, perr := writePolicyFile(channelID, policy); perr != nil {
			slog.Warn("Command policy file setup failed", "channelId", channelID, "error", perr)
		} else {
			policyPath = p
		}
	}

	// Full SSH-like mode: spawn a login shell as the target user.
	// Uses "su - <user> -c bash --rcfile" to set custom PS1 after .bashrc
	// This ensures our PS1 (red for root, green for normal) takes effect.
	rcScript := buildRCScript(targetUser, cmdPipePath, policyPath, policy)
	cmd = exec.Command("su", "-", targetUser, "-c", "bash --rcfile "+rcScript)
	cmd.Env = loginEnv(targetUser)

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Rows: uint16(rows),
		Cols: uint16(cols),
	})
	if err != nil {
		// Roll back per-user count and pipe on failure
		s.releaseChannelUser(channelID)
		if cmdPipeFile != nil {
			cmdPipeFile.Close()
		}
		if cmdPipePath != "" {
			os.Remove(cmdPipePath)
		}
		if policyPath != "" {
			os.Remove(policyPath)
		}
		return fmt.Errorf("pty.Start: %w", err)
	}

	if f, perr := pollable(ptmx); perr == nil {
		ptmx = f
	} else {
		slog.Warn("PTY stays in blocking mode", "channelId", channelID, "error", perr)
	}

	ch := &channel{
		ptyFile:      ptmx,
		proc:         cmd.Process,
		auditDone:    make(chan struct{}),
		readDone:     make(chan struct{}),
		exited:       make(chan struct{}),
		lastActive:   time.Now(),
		scrollback:   make([]byte, scrollbackSize), // ring buffer for session resume
		rcScriptPath: rcScript,
		policyPath:   policyPath,
		policyUser:   policyUser(policy),
		cmdPipePath:  cmdPipePath,
		cmdPipeFile:  cmdPipeFile,
	}
	s.channels[channelID] = ch

	slog.Info("PTY spawned",
		"channelId", channelID,
		"pid", cmd.Process.Pid,
		"shell", s.shell,
		"runAsUser", s.runAsUser,
		"cols", cols,
		"rows", rows,
	)

	// Read loop — pipe PTY output to gateway
	go s.readLoop(channelID, ch)

	// Wait for process exit
	go s.waitLoop(channelID, ch)

	// Command-audit reader — parse shell-hook records from the FIFO
	if cmdPipeFile != nil {
		go s.commandReadLoop(channelID, ch)
	}

	return nil
}

// WriteToChannel writes data (keystrokes) to a PTY's stdin.
func (s *Spawner) WriteToChannel(channelID uint32, data []byte) error {
	s.mu.RLock()
	ch, ok := s.channels[channelID]
	s.mu.RUnlock()

	if !ok {
		return fmt.Errorf("channel %d not found", channelID)
	}

	// Track activity for idle timeout
	ch.activeMu.Lock()
	ch.lastActive = time.Now()
	ch.activeMu.Unlock()

	return ch.input.write(ch.ptyFile, data)
}

// ChannelExited returns a channel that is closed once the shell has ended and
// all of its output has been delivered; for an unknown channel it already is.
func (s *Spawner) ChannelExited(channelID uint32) <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if ch, ok := s.channels[channelID]; ok {
		return ch.exited
	}
	return closedChan
}

// ResizeChannel resizes a PTY.
func (s *Spawner) ResizeChannel(channelID uint32, cols, rows int) error {
	s.mu.RLock()
	ch, ok := s.channels[channelID]
	s.mu.RUnlock()

	if !ok {
		return fmt.Errorf("channel %d not found", channelID)
	}

	ws := struct {
		Row uint16
		Col uint16
		X   uint16
		Y   uint16
	}{
		Row: uint16(rows),
		Col: uint16(cols),
	}

	// Not ptyFile.Fd(): that would switch the file back to blocking mode.
	raw, err := ch.ptyFile.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
	}); err != nil {
		return err
	}
	if errno != 0 {
		return fmt.Errorf("TIOCSWINSZ: %v", errno)
	}

	return nil
}

// CloseChannel kills a PTY channel.
func (s *Spawner) CloseChannel(channelID uint32) {
	s.mu.Lock()
	ch, ok := s.channels[channelID]
	if ok {
		delete(s.channels, channelID)
	}
	s.mu.Unlock()

	if !ok {
		return
	}

	s.teardown(channelID, ch)
}

// evictDetachedLocked kills the user's longest-detached shell to make room
// under maxPerUser. Caller must hold s.mu (and not s.userMu). Returns false
// when the user has no detached shell to evict.
func (s *Spawner) evictDetachedLocked(userID string) bool {
	var victimID uint32
	var victim *channel
	var oldest time.Time

	s.userMu.Lock()
	for id, ch := range s.channels {
		if s.channelUser[id] != userID {
			continue
		}
		ch.activeMu.Lock()
		detachedAt := ch.detachedAt
		ch.activeMu.Unlock()
		if detachedAt.IsZero() {
			continue
		}
		if victim == nil || detachedAt.Before(oldest) {
			victimID, victim, oldest = id, ch, detachedAt
		}
	}
	s.userMu.Unlock()

	if victim == nil {
		return false
	}

	slog.Warn("Evicting detached PTY to make room under the per-user limit",
		"channelId", victimID,
		"detachedFor", time.Since(oldest).Round(time.Second),
	)
	delete(s.channels, victimID)
	s.teardown(victimID, victim)
	// onClose tells the gateway; run it off this goroutine because s.mu is held.
	go s.onClose(victimID)
	return true
}

// MarkAllDetached flags every open shell as orphaned. Called when the gateway
// tunnel drops: until the gateway resumes a channel, nobody is attached to it.
func (s *Spawner) MarkAllDetached() {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ch := range s.channels {
		ch.activeMu.Lock()
		if ch.detachedAt.IsZero() {
			ch.detachedAt = now
		}
		ch.activeMu.Unlock()
	}
}

// ReplayScrollback marks a resumed channel attached again and hands its
// scrollback to send. readLoop appends to the ring and forwards live output
// under the same lock, so the replay never overlaps or reorders live output.
func (s *Spawner) ReplayScrollback(channelID uint32, send func(scrollback []byte)) bool {
	s.mu.RLock()
	ch, ok := s.channels[channelID]
	s.mu.RUnlock()
	if !ok || ch.hasExited() {
		return false
	}

	ch.activeMu.Lock()
	ch.detachedAt = time.Time{}
	ch.activeMu.Unlock()
	if ch.attached != nil {
		ch.attachedOnce.Do(func() { close(ch.attached) })
	}

	ch.scrollbackMu.Lock()
	defer ch.scrollbackMu.Unlock()
	send(ch.scrollbackSnapshotLocked())
	return true
}

// teardown releases a channel already removed from s.channels.
func (s *Spawner) teardown(channelID uint32, ch *channel) {
	s.releaseChannelUser(channelID)

	ch.input.close()
	if !ch.hasExited() {
		hangupForeground(ch)
	}
	ch.ptyFile.Close()
	if ch.proc != nil {
		_ = ch.proc.Signal(syscall.SIGTERM)
		proc := ch.proc
		go func() {
			time.Sleep(2 * time.Second)
			_ = proc.Signal(syscall.SIGKILL)
		}()
	}

	if ch.rcScriptPath != "" && ch.rcScriptPath != "/dev/null" {
		os.Remove(ch.rcScriptPath)
	}

	if ch.policyPath != "" {
		os.Remove(ch.policyPath)
	}

	// Clean up the command-audit FIFO — closing the read fd unblocks the
	// reader goroutine; removing the path drops the named pipe.
	if ch.cmdPipeFile != nil {
		ch.cmdPipeFile.Close()
	}
	if ch.cmdPipePath != "" {
		os.Remove(ch.cmdPipePath)
	}

	slog.Info("Channel closed", "channelId", channelID)
}

// ExecResult is the outcome of a non-interactive command execution (MCP).
type ExecResult struct {
	ExitCode        int
	Stdout          []byte
	Stderr          []byte
	DurationMs      int64
	StdoutTruncated bool
	StderrTruncated bool
	// TimedOut is true when the command hit its timeout and its process
	// group was killed — distinguishes "killed" from a real exit code.
	TimedOut bool
}

const execOutputCap = 256 * 1024 // 256 KB per stream

// execOutputGrace is how long output is still read after a command has exited.
const execOutputGrace = 3 * time.Second

type limitedBuffer struct {
	buf       []byte
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(b.buf) >= execOutputCap {
		b.truncated = true
		return len(p), nil
	}
	room := execOutputCap - len(b.buf)
	take := len(p)
	if take > room {
		take = room
		b.truncated = true
	}
	b.buf = append(b.buf, p[:take]...)
	return len(p), nil
}

// streamingWriter feeds the bounded buffer AND forwards each chunk to the
// gateway as it arrives, so the AI assistant can stream live command output.
type streamingWriter struct {
	limit    *limitedBuffer
	stream   string
	onOutput func(stream string, data []byte)
}

func (w *streamingWriter) Write(p []byte) (int, error) {
	if w.onOutput != nil && len(p) > 0 {
		w.onOutput(w.stream, p)
	}
	return w.limit.Write(p)
}

// ExecCommand runs a single command without a PTY, as the configured runAsUser,
// and captures bounded stdout/stderr. Used by the MCP server's run_command tool.
// onOutput (optional) receives each stdout/stderr chunk as it streams.
func (s *Spawner) ExecCommand(command, cwd string, timeout time.Duration, onOutput func(stream string, data []byte)) *ExecResult {
	started := time.Now()
	targetUser := s.runAsUser
	if targetUser == "" {
		targetUser = "root"
	}

	var cmd *exec.Cmd
	if targetUser == "root" {
		cmd = exec.Command("sh", "-c", command)
	} else {
		cmd = exec.Command("su", "-", targetUser, "-c", command)
	}
	if cwd != "" {
		cmd.Dir = cwd
	}

	var stdout, stderr limitedBuffer
	cmd.Stdout = &streamingWriter{limit: &stdout, stream: "stdout", onOutput: onOutput}
	cmd.Stderr = &streamingWriter{limit: &stderr, stream: "stderr", onOutput: onOutput}

	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// A command that leaves a daemon behind (`myapp &`) hands it our output
	// pipes, and Wait would block until the daemon exits, holding an exec slot
	// for good. Stop reading shortly after the command itself has ended.
	cmd.WaitDelay = execOutputGrace

	// Start in its own process group so a timeout can kill grandchildren too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return &ExecResult{
			ExitCode:   -1,
			Stderr:     []byte(err.Error()),
			DurationMs: time.Since(started).Milliseconds(),
		}
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	exitCode := -1
	timedOut := false
	select {
	case err := <-done:
		if err == nil || errors.Is(err, exec.ErrWaitDelay) {
			exitCode = 0 // ErrWaitDelay is only returned for a successful exit
		} else if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		}
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		exitCode = -1
		timedOut = true
	}

	return &ExecResult{
		ExitCode:        exitCode,
		Stdout:          stdout.buf,
		Stderr:          stderr.buf,
		DurationMs:      time.Since(started).Milliseconds(),
		StdoutTruncated: stdout.truncated,
		StderrTruncated: stderr.truncated,
		TimedOut:        timedOut,
	}
}

// CloseAll kills all active PTY channels in parallel.
func (s *Spawner) CloseAll() {
	s.mu.Lock()
	ids := make([]uint32, 0, len(s.channels))
	for id := range s.channels {
		ids = append(ids, id)
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(chID uint32) {
			defer wg.Done()
			s.CloseChannel(chID)
		}(id)
	}
	wg.Wait()
}

// ActiveCount returns the number of active channels.
func (s *Spawner) ActiveCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.channels)
}

// SetIdleTimeout configures the idle timeout for PTY channels.
// Channels with no input for this duration are automatically closed.
func (s *Spawner) SetIdleTimeout(d time.Duration) {
	s.idleTimeout = d
}

// SetMaxPerUser configures the maximum number of concurrent channels per user.
// Zero means no per-user limit here; the setting MAX_PER_USER has none, see
// config.UserLimit.
func (s *Spawner) SetMaxPerUser(n int) {
	s.maxPerUser = n
}

// SetChannelUser associates a channel with a user ID for per-user limit tracking.
// Must be called BEFORE OpenChannel for the limit to be enforced.
func (s *Spawner) SetChannelUser(channelID uint32, userID string) {
	if userID == "" {
		return
	}
	s.userMu.Lock()
	s.channelUser[channelID] = userID
	s.userMu.Unlock()
}

// SetCommandCallback registers the command-audit callback.
// When set, each opened channel gets a FIFO + injected shell hook, and
// captured commands are delivered to cb as JSON CommandEventPayload bytes.
func (s *Spawner) SetCommandCallback(cb CommandCallback) {
	s.onCommand = cb
}

// SetChannelSession associates a channel with a backend sessionId so command
// audit records for direct/relay sessions can be attributed server-side.
// Gateway sessions don't set this (the backend uses its channel binding).
func (s *Spawner) SetChannelSession(channelID uint32, sessionID string) {
	if sessionID == "" {
		return
	}
	s.userMu.Lock()
	s.channelSession[channelID] = sessionID
	s.userMu.Unlock()
}

// IsLocalChannel reports whether a channel belongs to a direct or relay session.
func (s *Spawner) IsLocalChannel(channelID uint32) bool {
	s.userMu.Lock()
	defer s.userMu.Unlock()
	_, ok := s.channelSession[channelID]
	return ok
}

// releaseChannelUser decrements the per-user count when a channel closes.
func (s *Spawner) releaseChannelUser(channelID uint32) {
	s.userMu.Lock()
	defer s.userMu.Unlock()
	if uid, ok := s.channelUser[channelID]; ok {
		s.userChannels[uid]--
		if s.userChannels[uid] <= 0 {
			delete(s.userChannels, uid)
		}
		delete(s.channelUser, channelID)
	}
	delete(s.channelSession, channelID)
}

// idleReaper periodically checks for idle channels and closes them.
func (s *Spawner) idleReaper() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if s.idleTimeout <= 0 {
			continue
		}

		now := time.Now()
		var idleChannels []uint32

		s.mu.RLock()
		for id, ch := range s.channels {
			ch.activeMu.Lock()
			idle := now.Sub(ch.lastActive)
			ch.activeMu.Unlock()
			if idle > s.idleTimeout {
				idleChannels = append(idleChannels, id)
			}
		}
		s.mu.RUnlock()

		for _, id := range idleChannels {
			slog.Warn("Closing idle PTY channel", "channelId", id, "idleTimeout", s.idleTimeout)
			s.CloseChannel(id)
			s.onClose(id)
		}
	}
}

// Notify prints a message from the agent in every open terminal. It is part of
// the output, not input: the shell does not see it.
func (s *Spawner) Notify(message string) {
	s.notify(message, func(uint32) bool { return true })
}

func (s *Spawner) notify(message string, to func(channelID uint32) bool) {
	s.mu.RLock()
	open := make(map[uint32]*channel, len(s.channels))
	for id, ch := range s.channels {
		if to(id) {
			open[id] = ch
		}
	}
	s.mu.RUnlock()

	line := []byte("\r\n\x1b[33m[WarnHack] " + message + "\x1b[0m\r\n")
	var sent sync.WaitGroup
	for id, ch := range open {
		sent.Add(1)
		go func() {
			defer sent.Done()
			ch.scrollbackMu.Lock()
			defer ch.scrollbackMu.Unlock()
			s.deliverLocked(id, ch, line)
		}()
	}
	done := make(chan struct{})
	go func() { sent.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second): // a client that does not read cannot hold us up
	}
}

// deliverLocked keeps output for a later resume and sends it to the client.
// The caller holds ch.scrollbackMu.
func (s *Spawner) deliverLocked(channelID uint32, ch *channel, data []byte) {
	n := len(data)
	// Capture output into scrollback ring buffer for session resume
	remaining := len(ch.scrollback) - ch.scrollbackPos
	if n <= remaining {
		copy(ch.scrollback[ch.scrollbackPos:], data)
		ch.scrollbackPos += n
		if ch.scrollbackPos >= len(ch.scrollback) {
			ch.scrollbackPos = 0
			ch.scrollbackFull = true
		}
	} else {
		copy(ch.scrollback[ch.scrollbackPos:], data[:remaining])
		copy(ch.scrollback, data[remaining:])
		ch.scrollbackPos = n - remaining
		ch.scrollbackFull = true
	}

	// Check for per-channel output override (direct sessions)
	s.overrideMu.RLock()
	override, hasOverride := s.channelOutputOverrides[channelID]
	s.overrideMu.RUnlock()

	// Forward while still holding scrollbackMu so a concurrent resume
	// replay (ReplayScrollback) sees each chunk exactly once.
	if hasOverride {
		override(channelID, data)
	} else {
		// Default path: send through gateway WebSocket tunnel
		s.onData(channelID, data)
	}
}

func (s *Spawner) readLoop(channelID uint32, ch *channel) {
	defer close(ch.readDone)
	buf := make([]byte, 32768) // 32KB buffer for better throughput on fast output
	for {
		n, err := ch.ptyFile.Read(buf)
		if n > 0 {
			ch.scrollbackMu.Lock()
			s.deliverLocked(channelID, ch, buf[:n])
			ch.scrollbackMu.Unlock()
		}
		if err != nil {
			if err != io.EOF {
				slog.Debug("PTY read ended", "channelId", channelID, "error", err)
			}
			return
		}
	}
}

// RegisterChannelOutput sets a per-channel output override for direct sessions.
// When set, PTY output for this channel goes to the override callback instead
// of the default onData (gateway tunnel). Used by the direct listener.
func (s *Spawner) RegisterChannelOutput(channelID uint32, cb func(channelID uint32, data []byte)) {
	s.overrideMu.Lock()
	s.channelOutputOverrides[channelID] = cb
	s.overrideMu.Unlock()
	slog.Debug("Channel output override registered", "channelId", channelID)
}

// UnregisterChannelOutput removes a per-channel output override.
func (s *Spawner) UnregisterChannelOutput(channelID uint32) {
	s.overrideMu.Lock()
	delete(s.channelOutputOverrides, channelID)
	s.overrideMu.Unlock()
	slog.Debug("Channel output override removed", "channelId", channelID)
}

// GetScrollback returns the recent PTY output for a channel (up to 64KB).
// Used for session resume — replays missed output to reconnecting clients.
func (s *Spawner) GetScrollback(channelID uint32) []byte {
	s.mu.RLock()
	ch, ok := s.channels[channelID]
	s.mu.RUnlock()
	if !ok {
		return nil
	}

	ch.scrollbackMu.Lock()
	defer ch.scrollbackMu.Unlock()
	return ch.scrollbackSnapshotLocked()
}

// scrollbackSnapshotLocked copies the ring buffer in order. Caller holds scrollbackMu.
func (ch *channel) scrollbackSnapshotLocked() []byte {
	if !ch.scrollbackFull && ch.scrollbackPos == 0 {
		return nil // No output yet
	}

	if !ch.scrollbackFull {
		// Buffer hasn't wrapped — return [0..pos)
		out := make([]byte, ch.scrollbackPos)
		copy(out, ch.scrollback[:ch.scrollbackPos])
		return out
	}

	// Buffer has wrapped — return [pos..end] + [0..pos)
	size := len(ch.scrollback)
	out := make([]byte, size)
	n := copy(out, ch.scrollback[ch.scrollbackPos:])
	copy(out[n:], ch.scrollback[:ch.scrollbackPos])

	// The oldest byte is an arbitrary point in the stream, very likely inside
	// an escape sequence or a multi-byte character. Replaying from there
	// prints the tail of that sequence as literal junk. Skip to the first
	// line break so the replay starts on a clean boundary.
	if nl := bytes.IndexByte(out[:min(len(out), 4096)], '\n'); nl >= 0 {
		out = out[nl+1:]
	}
	return out
}

// IsChannelAlive returns true if the channel exists and its PTY process is running.
func (s *Spawner) IsChannelAlive(channelID uint32) bool {
	s.mu.RLock()
	ch, ok := s.channels[channelID]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	return !ch.hasExited()
}

func (ch *channel) hasExited() bool {
	select {
	case <-ch.exited:
		return true
	default:
		return false
	}
}

// waitLoop releases the channel when its shell ends by itself. The gateway is
// only told; it does not answer with a CLOSE_CHANNEL, so without this every
// `exit` kept its slot, and after maxPerUser of them the user could not open a
// terminal until the idle timeout.
func (s *Spawner) waitLoop(channelID uint32, ch *channel) {
	_, _ = ch.proc.Wait()
	slog.Info("PTY process exited", "channelId", channelID)

	select {
	case <-ch.readDone:
	case <-time.After(drainGrace):
	}

	s.mu.Lock()
	open := s.channels[channelID] == ch
	if open {
		delete(s.channels, channelID)
	}
	s.mu.Unlock()
	close(ch.exited)
	if open {
		s.teardown(channelID, ch)
	} else if ch.cmdPipePath != "" {
		// The shell's last prompt may have recreated it as a plain file.
		os.Remove(ch.cmdPipePath)
	}
	s.onClose(channelID)
}

// setupCommandPipe creates a per-channel FIFO for command-audit records.
// The FIFO is owned by the target user (so the su'd shell can write to it) and
// opened O_RDWR by the agent (root) so the reader never sees EOF between writes.
func (s *Spawner) setupCommandPipe(channelID uint32, targetUser string) (string, *os.File, error) {
	dir, err := runtimedir.Path()
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, fmt.Sprintf(runtimedir.Prefix+"cmd-%d-%d.pipe", channelID, time.Now().UnixNano()))
	_ = os.Remove(path)
	if err := syscall.Mkfifo(path, 0600); err != nil {
		return "", nil, fmt.Errorf("mkfifo: %w", err)
	}

	// Allow the target (su'd) user to write to the FIFO. Agent runs as root,
	// so it retains read access regardless of ownership.
	if targetUser != "" && targetUser != "root" {
		if uid, gid, err := lookupUID(targetUser); err == nil {
			if cerr := os.Chown(path, int(uid), int(gid)); cerr != nil {
				// Fall back to world-writable so capture still works (best-effort).
				slog.Warn("Could not chown command pipe; falling back to 0666",
					"user", targetUser, "error", cerr)
				_ = os.Chmod(path, 0666)
			}
		} else {
			_ = os.Chmod(path, 0666)
		}
	}

	// O_RDWR keeps the pipe open even when no writer is connected.
	f, err := os.OpenFile(path, os.O_RDWR, os.ModeNamedPipe)
	if err != nil {
		os.Remove(path)
		return "", nil, fmt.Errorf("open pipe: %w", err)
	}
	return path, f, nil
}

// commandReadLoop reads shell-hook records from a channel's FIFO and emits
// COMMAND_EVENT payloads via the onCommand callback. Exits when the pipe fd
// is closed (on channel close).
func (s *Spawner) commandReadLoop(channelID uint32, ch *channel) {
	f := ch.cmdPipeFile
	if f == nil {
		return
	}
	defer close(ch.auditDone)
	records := bufio.NewReaderSize(f, 64*1024)
	line := ch.auditRest
	for {
		part, err := records.ReadString('\n')
		if line += part; err != nil {
			ch.auditRest = line // for the next version, see handover.go
			return
		}
		if len(line) <= maxAuditRecord {
			s.handleCommandLine(channelID, strings.TrimRight(line, "\r\n"))
		}
		line = ""
	}
}

// maxAuditRecord bounds one command record; a longer one is not a command.
const maxAuditRecord = 1 << 20

// handleCommandLine parses one FIFO record:
//
//	WARNHACK_CMD \t <ts> \t <exitCode> \t <base64 cwd> \t <base64 cmd>
//
// Policy records (WARNHACK_POLICY_HIT) are dispatched separately.
func (s *Spawner) handleCommandLine(channelID uint32, line string) {
	const policyPrefix = "WARNHACK_POLICY_HIT\t"
	if strings.HasPrefix(line, policyPrefix) {
		s.handlePolicyHitLine(channelID, line)
		return
	}

	const prefix = "WARNHACK_CMD\t"
	if !strings.HasPrefix(line, prefix) {
		return
	}
	parts := strings.Split(line, "\t")
	if len(parts) != 5 {
		return
	}

	cwdBytes, _ := base64.StdEncoding.DecodeString(parts[3])
	cmdBytes, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil {
		return
	}
	command := strings.TrimSpace(string(cmdBytes))
	if command == "" {
		return
	}

	// Normalise timestamp to unix milliseconds.
	ts, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if ts > 0 && ts < 1_000_000_000_000 {
		ts *= 1000 // value was in seconds
	}
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	}

	payload := map[string]interface{}{
		"channelId": channelID,
		"command":   command,
		"cwd":       string(cwdBytes),
		"ts":        ts,
		"shell":     "bash",
		"source":    "shell_hook",
	}
	if ec, e := strconv.Atoi(strings.TrimSpace(parts[2])); e == nil {
		payload["exitCode"] = ec
	}

	s.userMu.Lock()
	if sid, ok := s.channelSession[channelID]; ok {
		payload["sessionId"] = sid
	}
	s.userMu.Unlock()

	cb := s.onCommand
	if cb == nil {
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	cb(channelID, data)
}

// handlePolicyHitLine parses one FIFO policy record:
//
//	WARNHACK_POLICY_HIT \t <ts> \t <category> \t <base64 pattern> \t <base64 cwd> \t <base64 cmd>
//
// A command the shell trap refused before execution. Forwarded as a
// COMMAND_EVENT with policyAction set so the backend can record the blocked
// attempt; the category is "blocked" today.
func (s *Spawner) handlePolicyHitLine(channelID uint32, line string) {
	parts := strings.Split(line, "\t")
	if len(parts) != 6 {
		return
	}

	patBytes, _ := base64.StdEncoding.DecodeString(parts[3])
	cwdBytes, _ := base64.StdEncoding.DecodeString(parts[4])
	cmdBytes, err := base64.StdEncoding.DecodeString(parts[5])
	if err != nil {
		return
	}
	command := strings.TrimSpace(string(cmdBytes))
	if command == "" {
		return
	}

	// Normalise timestamp to unix milliseconds.
	ts, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if ts > 0 && ts < 1_000_000_000_000 {
		ts *= 1000
	}
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	}

	payload := map[string]interface{}{
		"channelId":    channelID,
		"command":      command,
		"cwd":          string(cwdBytes),
		"ts":           ts,
		"shell":        "bash",
		"source":       "shell_hook",
		"policyAction": parts[2],
		"pattern":      string(patBytes),
	}

	s.userMu.Lock()
	if sid, ok := s.channelSession[channelID]; ok {
		payload["sessionId"] = sid
	}
	s.userMu.Unlock()

	cb := s.onCommand
	if cb == nil {
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	cb(channelID, data)
}

// sanitizeEnv returns a clean environment without sensitive variables.
func sanitizeEnv() []string {
	safe := []string{
		"TERM=xterm-256color",
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
	}

	// Carry over safe vars from current environment
	allowed := map[string]bool{
		"HOME": true, "USER": true, "LOGNAME": true,
		"PATH": true, "SHELL": true, "HOSTNAME": true,
	}

	for _, e := range os.Environ() {
		for k := range allowed {
			if len(e) > len(k) && e[:len(k)+1] == k+"=" {
				safe = append(safe, e)
				break
			}
		}
	}

	return safe
}

// loginEnv builds a proper login environment for the target user,
// similar to what SSH would provide.
func loginEnv(username string) []string {
	env := []string{
		"TERM=xterm-256color",
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
	}

	u, err := user.Lookup(username)
	if err != nil {
		slog.Warn("Could not lookup user for login env", "user", username, "error", err)
		env = append(env, "HOME=/home/"+username)
		env = append(env, "USER="+username)
		env = append(env, "LOGNAME="+username)
		env = append(env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
		return env
	}

	shell := u.HomeDir + "/.bashrc"
	userShell := "/bin/bash"
	// Try to detect user's shell from /etc/passwd
	if s := detectUserShell(username); s != "" {
		userShell = s
	}
	_ = shell // suppress unused

	env = append(env,
		"HOME="+u.HomeDir,
		"USER="+username,
		"LOGNAME="+username,
		"SHELL="+userShell,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	)

	return env
}

// buildPS1 creates a custom shell prompt with visual distinction for root users.
// Root users get a STRONG red/bold prompt as a warning, normal users get green.
// Format: user@hostname:path$ (or # for root)
func buildPS1(username string) string {
	if username == "root" {
		// STRONG red bold prompt for root: \e[1;91m = bright red (more visible)
		return `\[\e[1;91m\]\u@\h\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ `
	}
	// Green prompt for normal users
	return `\[\e[1;32m\]\u@\h\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ `
}

// commandAuditHook is appended to the per-session rcfile. It installs a
// PROMPT_COMMAND hook that writes one structured record per executed command
// to the FIFO named in $WARNHACK_CMD_PIPE. It self-disables when that env var
// is unset. De-duplicates by history number and base64-encodes cwd + command
// to survive tabs/newlines..
//
// NOTE: this is a Go raw-string literal, so the bash-level "\t"/"\n" escapes are
// preserved verbatim for bash `printf` to interpret.
const commandAuditHook = `
# ─── WarnHack command audit hook ───
if [ -n "$WARNHACK_CMD_PIPE" ]; then
  __wh_primed=0
  __wh_last_hist=-1
  __wh_log() {
    local ec=$?
    local h n cmd ts
    h=$(HISTTIMEFORMAT='' history 1 2>/dev/null) || return
    n=$(printf '%s' "$h" | awk '{print $1}')
    if [ "$__wh_primed" = "0" ]; then
      __wh_primed=1
      __wh_last_hist="$n"
      return
    fi
    [ "$n" = "$__wh_last_hist" ] && return
    __wh_last_hist="$n"
    cmd=$(printf '%s' "$h" | sed 's/^[ ]*[0-9][0-9]*[ ]*//')
    [ -z "$cmd" ] && return
    ts=$(date +%s%3N 2>/dev/null || date +%s)
    # The agent removes the pipe when the terminal closes; writing to its name
    # then would leave a file behind.
    [ -p "$WARNHACK_CMD_PIPE" ] || return
    printf 'WARNHACK_CMD\t%s\t%s\t%s\t%s\n' \
      "$ts" "$ec" \
      "$(printf '%s' "$PWD" | base64 | tr -d '\n')" \
      "$(printf '%s' "$cmd" | base64 | tr -d '\n')" \
      >> "$WARNHACK_CMD_PIPE" 2>/dev/null
  }
  case "$PROMPT_COMMAND" in
    *__wh_log*) ;;
    *) PROMPT_COMMAND="__wh_log${PROMPT_COMMAND:+; $PROMPT_COMMAND}" ;;
  esac
fi
`

// shellSingleQuote safely single-quotes a string for embedding in a bash script.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// buildRCScript creates a temporary bash rc file that sources the user's .bashrc
// and then sets our custom PS1 (so it takes precedence). When cmdPipePath is set,
// it also exports WARNHACK_CMD_PIPE inside the script (NOT via the process env,
// which `su -` would strip) so the command-audit hook activates. When the org
// uses block mode, it additionally enables the live command policy:
// extdebug + a DEBUG trap that consults the per-session policy file.
func buildRCScript(username, cmdPipePath, policyPath string, policy *CommandPolicy) string {
	// Create temp file for rc script
	dir, err := runtimedir.Path()
	if err != nil {
		slog.Warn("Failed to create the rc file", "error", err)
		return "/dev/null"
	}
	tmpFile, err := os.CreateTemp(dir, runtimedir.Prefix+"rc-*.sh")
	if err != nil {
		slog.Warn("Failed to create temp rc file", "error", err)
		return "/dev/null"
	}

	u, _ := user.Lookup(username)
	homeDir := "/root"
	if u != nil {
		homeDir = u.HomeDir
	} else if username != "root" {
		homeDir = "/home/" + username
	}

	ps1 := buildPS1(username)

	// Script: source user's bashrc first, then override PS1
	script := fmt.Sprintf(`# WarnHack Terminal RC
# Source system bashrc
[ -f /etc/bash.bashrc ] && . /etc/bash.bashrc
# Source user bashrc
[ -f %s/.bashrc ] && . %s/.bashrc
# Enable bash completion if available
if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
fi
# Override PS1 with WarnHack styling (bright red for root, green for normal)
export PS1='%s'
`, homeDir, homeDir, ps1)

	// Append the command-audit hook. The hook self-disables unless the agent
	// set WARNHACK_CMD_PIPE in the environment.
	if cmdPipePath != "" {
		// Export the pipe path INSIDE the rcfile — survives `su -` env reset.
		script += "\nexport WARNHACK_CMD_PIPE=" + shellSingleQuote(cmdPipePath) + "\n"
	}
	script += commandAuditHook

	// Append the live-terminal command-policy wrapper when the org uses block mode.
	//
	// extdebug is REQUIRED: without it bash ignores a DEBUG trap's
	// non-zero return and the "blocked" command still executes — the v1
	// implementation printed the block message and ran the command anyway.
	// extdebug also propagates the trap into functions/subshells, so compound
	// commands are checked per segment.
	if policy != nil && policy.Policy == "block" && policyPath != "" {
		// Export the policy path INSIDE the rcfile — survives `su -` env reset.
		script += "\nshopt -s extdebug\n"
		script += "\nexport WARNHACK_POLICY=" + shellSingleQuote(policyPath) + "\n"
		script += commandPolicyTrap
	}

	if _, err := tmpFile.WriteString(script); err != nil {
		slog.Warn("Failed to write rc script", "error", err)
		tmpFile.Close()
		return "/dev/null"
	}
	tmpFile.Close()

	// Make readable
	os.Chmod(tmpFile.Name(), 0644)

	return tmpFile.Name()
}

// commandPolicyTrap is the live-terminal command policy wrapper appended to
// the rcfile in block mode. The DEBUG trap fires before every simple command —
// segments of compound commands (&& || ; |), subshells and $(…) substitutions
// are each checked on their own — and returning non-zero (with extdebug) skips
// that command before execution. Rules are NOT embedded here: the trap sources
// the per-session policy file ($WARNHACK_POLICY) on every check so gateway
// POLICY_UPDATE rewrites (rule edits, approval grants) reach open sessions.
//
// SECURITY: fail-open outside explicit matches. With extdebug, ANY non-zero
// return from this trap skips the user's command — a buggy check must never
// silently disable the shell, so every error path returns 0.
//
// NOTE: this is a Go raw-string literal, so the bash-level "\t"/"\n" escapes
// are preserved verbatim for bash printf to interpret.
const commandPolicyTrap = `
# ─── WarnHack live command policy ───
# Report a blocked attempt into the command-audit FIFO so the
# backend can record it and create an approval request.
__wh_pol_report() {
    [ -p "${WARNHACK_CMD_PIPE:-}" ] || return 0
    printf 'WARNHACK_POLICY_HIT\t%s\tblocked\t%s\t%s\t%s\n' \
        "$(date +%s%3N 2>/dev/null || date +%s000)" \
        "$(printf '%s' "$2" | base64 2>/dev/null | tr -d '\n')" \
        "$(printf '%s' "${PWD:-}" | base64 2>/dev/null | tr -d '\n')" \
        "$(printf '%s' "$1" | base64 2>/dev/null | tr -d '\n')" \
        >> "$WARNHACK_CMD_PIPE" 2>/dev/null
    return 0
}
__wh_pol_check() {
    # Re-entrancy: this trap's own commands (read/date/printf/source) re-fire
    # the trap under extdebug's function tracing.
    if [ -n "${__wh_in_check:-}" ]; then
        return 0
    fi
    # Tab-completion runs compgen/complete and completion functions for every
    # keystroke — never block inside a completion.
    if [ -n "${COMP_LINE:-}" ]; then
        return 0
    fi
    local cmd="${BASH_COMMAND:-}"
    local pol="${WARNHACK_POLICY:-}"
    if [ -z "$cmd" ] || [ -z "$pol" ] || [ ! -f "$pol" ]; then
        return 0
    fi
    case " $cmd " in *" __wh_pol_check "*|*" __wh_pol_report "*) return 0 ;; esac

    __wh_in_check=1
    # Pre-initialize every array so a failed or partial source still leaves
    # them defined (plain length syntax, fail-open on source errors).
    __wh_allow_sub=(); __wh_allow_head=()
    __wh_danger_sub=(); __wh_danger_head=()
    __wh_block_sub=(); __wh_block_head=()
    __wh_grants=()
    # shellcheck disable=SC1090
    . "$pol" 2>/dev/null

    local pat head rest w1 i now_g g gexp gcmd
    now_g=""

    # Time-boxed per-user grants override every rule (org-approved exceptions).
    # The dim notice confirms the exception is active so users can see the
    # approval took effect.
    i=0
    while [ "$i" -lt "${#__wh_grants[@]}" ]; do
        g="${__wh_grants[$i]:-}"
        i=$((i+1))
        [ -n "$g" ] || continue
        gexp="${g%%|*}"
        gcmd="${g#*|}"
        if [ "$gcmd" = "$cmd" ]; then
            if [ -z "$now_g" ]; then
                now_g=$(date +%s%3N 2>/dev/null)
                case "$now_g" in ''|*[!0-9]*) now_g="$(date +%s)000" ;; esac
            fi
            if [ "${now_g:-0}" -lt "$gexp" ] 2>/dev/null; then
                printf '\033[90m[WarnHack] allowed by approval grant: %s\033[0m\n' "$cmd" >&2
                unset __wh_in_check
                return 0
            fi
        fi
    done

    # Command head for command-head rules: first word, path-stripped, after
    # up to two wrapper prefixes (sudo/nohup/doas/command/exec).
    rest="$cmd"
    w1=""
    for i in 1 2; do
        read -r w1 rest <<< "$rest" || true
        case "$w1" in
            sudo|doas|nohup|command|exec) continue ;;
        esac
        break
    done
    head="${w1##*/}"

    # Allowed rules win over every other match (kills false positives like
    # "man shutdown").
    i=0
    while [ "$i" -lt "${#__wh_allow_sub[@]}" ]; do
        pat="${__wh_allow_sub[$i]:-}"
        i=$((i+1))
        [ -n "$pat" ] || continue
        case "$cmd" in *"$pat"*)
            unset __wh_in_check
            return 0
            ;;
        esac
    done
    i=0
    while [ "$i" -lt "${#__wh_allow_head[@]}" ]; do
        pat="${__wh_allow_head[$i]:-}"
        i=$((i+1))
        [ -n "$pat" ] || continue
        case "$head" in "$pat"|"$pat."*)
            unset __wh_in_check
            return 0
            ;;
        esac
    done

    # Blocked rules — refuse before execution (the only non-zero return).
    i=0
    while [ "$i" -lt "${#__wh_block_sub[@]}" ]; do
        pat="${__wh_block_sub[$i]:-}"
        i=$((i+1))
        [ -n "$pat" ] || continue
        case "$cmd" in *"$pat"*)
            printf '\033[31m[WarnHack] blocked by command policy: %s\033[0m\n\033[90m[WarnHack] an approval request was sent to your organization — you will be notified when it is decided.\033[0m\n' "$cmd" >&2
            __wh_pol_report "$cmd" "$pat" || true
            unset __wh_in_check
            return 1
            ;;
        esac
    done
    i=0
    while [ "$i" -lt "${#__wh_block_head[@]}" ]; do
        pat="${__wh_block_head[$i]:-}"
        i=$((i+1))
        [ -n "$pat" ] || continue
        case "$head" in "$pat"|"$pat."*)
            printf '\033[31m[WarnHack] blocked by command policy: %s\033[0m\n\033[90m[WarnHack] an approval request was sent to your organization — you will be notified when it is decided.\033[0m\n' "$cmd" >&2
            __wh_pol_report "$cmd" "$pat" || true
            unset __wh_in_check
            return 1
            ;;
        esac
    done

    # "dangerous" (approval-gated) rules are parsed into __wh_danger_* by the
    # policy file but not enforced yet — approval grants arrive with the
    # approvals rollout.

    unset __wh_in_check
    return 0
}
trap __wh_pol_check DEBUG
`

// renderPolicy renders a CommandPolicy as a bash-sourceable policy file:
// arrays of allow/danger/block patterns by match mode plus per-user grants.
func renderPolicy(policy *CommandPolicy) string {
	rules := normalizePolicyRules(policy)

	var allowSub, allowHead, dangerSub, dangerHead, blockSub, blockHead []string
	for _, r := range rules {
		switch r.Category {
		case "allowed":
			if r.Mode == "command-head" {
				allowHead = append(allowHead, r.Pattern)
			} else {
				allowSub = append(allowSub, r.Pattern)
			}
		case "dangerous":
			if r.Mode == "command-head" {
				dangerHead = append(dangerHead, r.Pattern)
			} else {
				dangerSub = append(dangerSub, r.Pattern)
			}
		default: // blocked
			if r.Mode == "command-head" {
				blockHead = append(blockHead, r.Pattern)
			} else {
				blockSub = append(blockSub, r.Pattern)
			}
		}
	}

	var b strings.Builder
	b.WriteString("# WarnHack live-terminal policy (generated per session — do not edit).\n")
	b.WriteString("# Re-read by the shell trap before every command; the gateway rewrites this\n")
	b.WriteString("# file on POLICY_UPDATE so rule edits and approval grants apply to open sessions.\n")

	writeArr := func(name string, vals []string) {
		b.WriteString(name)
		if len(vals) == 0 {
			b.WriteString("=()\n")
			return
		}
		b.WriteString("=(")
		for _, v := range vals {
			b.WriteString("\n\t" + shellSingleQuote(v))
		}
		b.WriteString("\n)\n")
	}
	writeArr("__wh_allow_sub", allowSub)
	writeArr("__wh_allow_head", allowHead)
	// Parsed for forward-compat; enforcement of the approval-gated category
	// arrives with the approvals rollout.
	writeArr("__wh_danger_sub", dangerSub)
	writeArr("__wh_danger_head", dangerHead)
	writeArr("__wh_block_sub", blockSub)
	writeArr("__wh_block_head", blockHead)

	b.WriteString("__wh_grants=(")
	for _, g := range policy.Grants {
		b.WriteString("\n\t" + shellSingleQuote(fmt.Sprintf("%d|%s", g.ExpiresAt, g.Command)))
	}
	if len(policy.Grants) > 0 {
		b.WriteString("\n")
	}
	b.WriteString(")\n")

	return b.String()
}

// normalizePolicyRules merges structured rules with the legacy flat Blocklist
// (older gateways send only Blocklist): each legacy pattern becomes a
// blocked/substring rule. Structured rules take precedence when present.
func normalizePolicyRules(policy *CommandPolicy) []PolicyRule {
	if len(policy.Rules) > 0 {
		return policy.Rules
	}
	rules := make([]PolicyRule, 0, len(policy.Blocklist))
	for _, p := range policy.Blocklist {
		rules = append(rules, PolicyRule{Pattern: p, Mode: "substring", Category: "blocked"})
	}
	return rules
}

// writePolicyFile writes the per-session policy file for a channel and returns
// its path. Readable by the session's target user like the rcfile itself.
func writePolicyFile(channelID uint32, policy *CommandPolicy) (string, error) {
	dir, err := runtimedir.Path()
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, fmt.Sprintf(runtimedir.Prefix+"policy-%d-*.sh", channelID))
	if err != nil {
		return "", err
	}
	if _, err := tmp.WriteString(renderPolicy(policy)); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	if err := os.Chmod(tmp.Name(), 0644); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

func policyUser(policy *CommandPolicy) string {
	if policy == nil {
		return ""
	}
	return policy.UserID
}

// UpdatePolicy atomically rewrites the policy files of every open channel for
// userID. Returns how many live sessions were updated — 0 simply means the user
// has no live session (their next OPEN_CHANNEL carries the new policy anyway).
func (s *Spawner) UpdatePolicy(userID string, policy *CommandPolicy) int {
	if policy == nil || userID == "" {
		return 0
	}
	content := []byte(renderPolicy(policy))

	s.mu.Lock()
	defer s.mu.Unlock()

	s.userMu.Lock()
	var ids []uint32
	for cid, ch := range s.channels {
		if ch != nil && ch.policyPath != "" && (s.channelUser[cid] == userID || ch.policyUser == userID) {
			ids = append(ids, cid)
		}
	}
	s.userMu.Unlock()

	updated := 0
	for _, cid := range ids {
		ch := s.channels[cid]
		// Write-then-rename so the trap never sources a half-written file.
		tmp := ch.policyPath + ".tmp"
		if err := os.WriteFile(tmp, content, 0644); err != nil {
			slog.Warn("POLICY_UPDATE: rewrite failed", "channelId", cid, "error", err)
			continue
		}
		if err := os.Rename(tmp, ch.policyPath); err != nil {
			os.Remove(tmp)
			slog.Warn("POLICY_UPDATE: rename failed", "channelId", cid, "error", err)
			continue
		}
		updated++
	}
	return updated
}

// detectUserShell reads /etc/passwd to find the user's configured shell.
func detectUserShell(username string) string {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 7 && fields[0] == username {
			shell := strings.TrimSpace(fields[6])
			if shell != "" && shell != "/bin/false" && shell != "/usr/sbin/nologin" {
				return shell
			}
		}
	}
	return ""
}

// lookupUID returns the UID and GID for a username.
func lookupUID(username string) (uint32, uint32, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid uid %s: %w", u.Uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid gid %s: %w", u.Gid, err)
	}
	return uint32(uid), uint32(gid), nil
}
