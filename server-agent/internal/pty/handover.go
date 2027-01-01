package pty

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// An update replaces the program, not the process: the agent calls exec on the
// new version of itself. It keeps its process number, so the shells stay its
// children, systemd notices nothing, and open files marked for it stay open.
// What the old version knew about its shells goes along in a file in memory.
// It holds terminal output and must not reach the disk.

// handoverVersion changes when an older reader would misunderstand the content.
const handoverVersion = 1

const (
	// inputGrace is how long typed input may still take to reach the shells.
	inputGrace = 500 * time.Millisecond
	// quietGrace bounds the wait for the readers to stop.
	quietGrace = 2 * time.Second
	// auditGrace is how long the command records of a shell wait for the gateway
	// to take its channel back. Records sent before that belong to no channel.
	auditGrace = time.Minute
)

// ErrHandingOver refuses new shells during an update.
var ErrHandingOver = errors.New("the agent is being updated, please try again in a moment")

// Handover is what one version of the agent leaves to the next.
type Handover struct {
	Version int           `json:"version"`
	From    string        `json:"from"`
	Shells  []handedShell `json:"shells"`
	// Auth is what the authorizer knows about the channels.
	Auth json.RawMessage `json:"auth,omitempty"`
}

type handedShell struct {
	Channel    uint32 `json:"channel"`
	PID        int    `json:"pid"`
	PTY        int    `json:"pty"`  // file descriptor
	Pipe       int    `json:"pipe"` // file descriptor of the audit pipe, or -1
	PipePath   string `json:"pipePath"`
	PipeRest   string `json:"pipeRest"` // the beginning of a record
	RCPath     string `json:"rcPath"`
	PolicyPath string `json:"policyPath"`
	PolicyUser string `json:"policyUser"`
	User       string `json:"user"`
	LastActive int64  `json:"lastActive"` // unix milliseconds
	Scrollback []byte `json:"scrollback"`
	Input      []byte `json:"input"` // typed, but not read by the shell yet
}

// LocalCount counts the terminals that travel over the direct connection or the
// relay. Their connection ends with the program, so they do not survive an update.
func (s *Spawner) LocalCount() int {
	s.userMu.Lock()
	defer s.userMu.Unlock()
	return len(s.channelSession)
}

// NotifyLocal prints a message in the terminals LocalCount counts.
func (s *Spawner) NotifyLocal(message string) {
	s.notify(message, s.IsLocalChannel)
}

// HandOver stops looking after the shells and describes them for the next
// version. The shells run on. From then on this spawner only accepts CloseAll:
// if the update fails after all, the service restarts and ends them.
func (s *Spawner) HandOver() (*Handover, error) {
	s.mu.Lock()
	if s.handingOver {
		s.mu.Unlock()
		return nil, ErrHandingOver
	}
	s.handingOver = true
	var local []uint32
	kept := map[uint32]*channel{}
	for id, ch := range s.channels {
		if s.IsLocalChannel(id) {
			local = append(local, id)
		} else if !ch.hasExited() {
			kept[id] = ch
		}
	}
	s.mu.Unlock()
	for _, id := range local {
		s.CloseChannel(id)
	}

	h := &Handover{Version: handoverVersion}
	for id, ch := range kept {
		shell, err := s.handOverShell(id, ch)
		if err != nil && s.ended(id, ch) {
			continue // the user typed exit just now
		}
		if err != nil {
			return nil, fmt.Errorf("channel %d: %w", id, err)
		}
		h.Shells = append(h.Shells, *shell)
	}
	return h, nil
}

func (s *Spawner) ended(id uint32, ch *channel) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.channels[id] != ch
}

func (s *Spawner) handOverShell(id uint32, ch *channel) (*handedShell, error) {
	for end := time.Now().Add(inputGrace); ch.input.waiting() && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	// Wakes the reader and the writer. Output that comes now waits in the
	// terminal for the next version.
	if err := ch.ptyFile.SetDeadline(time.Unix(1, 0)); err != nil {
		return nil, err
	}
	timeout := time.After(quietGrace)
	select {
	case <-ch.readDone:
	case <-timeout:
		return nil, errors.New("its output is not taken")
	}
	if ch.cmdPipeFile != nil {
		if err := ch.cmdPipeFile.SetReadDeadline(time.Unix(1, 0)); err != nil {
			return nil, err
		}
		select {
		case <-ch.auditDone:
		case <-timeout:
			return nil, errors.New("its command records are not taken")
		}
	}

	shell := &handedShell{
		Channel: id, PID: ch.proc.Pid, Pipe: -1,
		PipePath: ch.cmdPipePath, PipeRest: ch.auditRest, RCPath: ch.rcScriptPath,
		PolicyPath: ch.policyPath, PolicyUser: ch.policyUser,
		Input: ch.input.stop(),
	}
	var err error
	if shell.PTY, err = inheritable(ch.ptyFile); err != nil {
		return nil, err
	}
	if ch.cmdPipeFile != nil {
		if shell.Pipe, err = inheritable(ch.cmdPipeFile); err != nil {
			return nil, err
		}
	}
	ch.activeMu.Lock()
	shell.LastActive = ch.lastActive.UnixMilli()
	ch.activeMu.Unlock()
	ch.scrollbackMu.Lock()
	shell.Scrollback = ch.scrollbackSnapshotLocked()
	ch.scrollbackMu.Unlock()
	s.userMu.Lock()
	shell.User = s.channelUser[id]
	s.userMu.Unlock()
	return shell, nil
}

// inheritable returns a second descriptor of f that exec leaves open.
func inheritable(f *os.File) (int, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd, dupErr := -1, error(nil)
	if err := raw.Control(func(old uintptr) { fd, dupErr = unix.FcntlInt(old, unix.F_DUPFD, 3) }); err != nil {
		return -1, err
	}
	return fd, dupErr
}

// Pack writes h into memory and returns a descriptor that exec leaves open.
func (h *Handover) Pack() (int, error) {
	raw, err := json.Marshal(h)
	if err != nil {
		return -1, err
	}
	fd, err := unix.MemfdCreate("warnhack-handover", unix.MFD_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("memfd: %w", err)
	}
	f := os.NewFile(uintptr(fd), "handover")
	defer f.Close()
	if _, err := f.Write(raw); err != nil {
		return -1, err
	}
	return inheritable(f)
}

// Unpack reads what the version before left behind the descriptor. All
// descriptors in it are closed for programs that are started from now on.
func Unpack(fd int) (*Handover, error) {
	unix.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "handover")
	defer f.Close()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var h Handover
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	for _, sh := range h.Shells {
		for _, fd := range []int{sh.PTY, sh.Pipe} {
			if fd > 2 {
				unix.CloseOnExec(fd)
			}
		}
	}
	if h.Version != handoverVersion {
		// Closing the terminals tells the shells to end, as a restart would.
		for _, sh := range h.Shells {
			_ = unix.Close(sh.PTY)
		}
		return nil, fmt.Errorf("version %s left its terminals in a form this one does not know (%d)", h.From, h.Version)
	}
	return &h, nil
}

// Files are the paths the shells still use.
func (h *Handover) Files() []string {
	var files []string
	for _, sh := range h.Shells {
		files = append(files, sh.PipePath, sh.RCPath, sh.PolicyPath)
	}
	return files
}

// TakeOver goes on with the shells of the version before. Call it once, after
// SetCommandCallback and before the gateway can ask for a channel.
func (s *Spawner) TakeOver(h *Handover) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, sh := range h.Shells {
		proc, err := os.FindProcess(sh.PID)
		if err != nil {
			_ = unix.Close(sh.PTY)
			continue
		}
		ch := &channel{
			ptyFile:  openDescriptor(sh.PTY, "/dev/ptmx"),
			proc:     proc,
			readDone: make(chan struct{}), exited: make(chan struct{}), auditDone: make(chan struct{}), attached: make(chan struct{}),
			lastActive: time.UnixMilli(sh.LastActive), detachedAt: now,
			scrollback:   make([]byte, scrollbackSize),
			rcScriptPath: sh.RCPath, policyPath: sh.PolicyPath, policyUser: sh.PolicyUser,
			cmdPipePath: sh.PipePath, auditRest: sh.PipeRest,
		}
		ch.scrollbackPos = copy(ch.scrollback, sh.Scrollback)
		if ch.scrollbackPos == len(ch.scrollback) {
			ch.scrollbackPos, ch.scrollbackFull = 0, true
		}
		if sh.Pipe >= 0 {
			ch.cmdPipeFile = openDescriptor(sh.Pipe, sh.PipePath)
		}
		s.channels[sh.Channel] = ch
		if sh.User != "" {
			s.userMu.Lock()
			s.channelUser[sh.Channel] = sh.User
			s.userChannels[sh.User]++
			s.userMu.Unlock()
		}
		if len(sh.Input) > 0 {
			_ = ch.input.write(ch.ptyFile, sh.Input)
		}

		go s.readLoop(sh.Channel, ch)
		go s.waitLoop(sh.Channel, ch)
		if ch.cmdPipeFile != nil {
			go func() {
				select {
				case <-ch.attached:
				case <-ch.exited:
				case <-time.After(auditGrace):
				}
				s.commandReadLoop(sh.Channel, ch)
			}()
		}
	}
	slog.Info("Terminals go on after the update", "from", h.From, "terminals", len(h.Shells))
}

func openDescriptor(fd int, name string) *os.File {
	_ = syscall.SetNonblock(fd, true)
	return os.NewFile(uintptr(fd), name)
}

// ReapStrangers waits for children the version before had besides the shells.
// Nobody else would, and they would stay in the process list when they end.
func (h *Handover) ReapStrangers() {
	known := map[int]bool{}
	for _, sh := range h.Shells {
		known[sh.PID] = true
	}
	tasks, _ := os.ReadDir("/proc/self/task")
	for _, t := range tasks {
		raw, _ := os.ReadFile("/proc/self/task/" + t.Name() + "/children")
		for _, field := range strings.Fields(string(raw)) {
			if pid, err := strconv.Atoi(field); err == nil && !known[pid] {
				if proc, err := os.FindProcess(pid); err == nil {
					go func() { _, _ = proc.Wait() }()
				}
			}
		}
	}
}
