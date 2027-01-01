package pty

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ErrInputFull means a program is not reading its input and the input queued
// for it has reached maxPendingInput. The input was not accepted.
var ErrInputFull = errors.New("the program is not reading its input")

var closedChan = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

const (
	// maxPendingInput bounds what is held for a program that does not read.
	maxPendingInput = 4 << 20
	// drainGrace is how long the last output is still read after a shell has
	// exited, while something it left behind holds the terminal open.
	drainGrace = 500 * time.Millisecond
)

// pollable returns the same PTY as a file the Go runtime can wait on.
//
// creack/pty leaves the file in blocking mode. Close then only takes effect
// once a pending Read returns, so closing a terminal did not hang it up: the
// shell was killed two seconds later instead of being told, and a reader was
// left behind for good when a background program kept the terminal open.
func pollable(f *os.File) (*os.File, error) {
	fd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_DUPFD_CLOEXEC, 0)
	if errno != 0 {
		return nil, errno
	}
	if err := syscall.SetNonblock(int(fd), true); err != nil {
		_ = syscall.Close(int(fd))
		return nil, err
	}
	name := f.Name()
	_ = f.Close()
	return os.NewFile(fd, name), nil
}

// inputQueue feeds a PTY from its own goroutine. A program that does not read
// its input fills the kernel's buffer, and a direct write then blocks. The
// caller is the gateway read loop, which every session on the agent shares.
type inputQueue struct {
	mu      sync.Mutex
	pending [][]byte
	bytes   int
	full    bool // refuse input until everything queued has been read
	running bool
	closed  bool
}

func (q *inputQueue) write(f *os.File, data []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return os.ErrClosed
	}
	if q.full || q.bytes+len(data) > maxPendingInput {
		// Accepting later input before the queue is empty would splice two
		// halves of a paste together.
		first := !q.full
		q.full = true
		if first {
			slog.Warn("Terminal input dropped: the program is not reading it", "pendingBytes", q.bytes)
		}
		return ErrInputFull
	}
	q.pending = append(q.pending, append([]byte(nil), data...))
	q.bytes += len(data)
	if !q.running {
		q.running = true
		go q.run(f)
	}
	return nil
}

func (q *inputQueue) run(f *os.File) {
	for {
		q.mu.Lock()
		if q.closed || len(q.pending) == 0 {
			q.pending, q.bytes, q.full, q.running = nil, 0, false, false
			q.mu.Unlock()
			return
		}
		next := q.pending[0]
		q.pending = q.pending[1:]
		q.mu.Unlock()

		n, err := f.Write(next)

		q.mu.Lock()
		q.bytes -= n
		if err != nil {
			q.pending = append([][]byte{next[n:]}, q.pending...)
			q.running = false
			// A deadline is an update of the agent: stop() asks for the rest.
			q.closed = true
			q.mu.Unlock()
			return
		}
		q.mu.Unlock()
	}
}

// waiting reports whether input is still on its way to the shell.
func (q *inputQueue) waiting() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.running
}

// stop ends the queue and returns what the shell has not read. The writer must
// have been woken, or it still holds a part.
func (q *inputQueue) stop() []byte {
	for end := time.Now().Add(time.Second); q.waiting() && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	return bytes.Join(q.pending, nil)
}

func (q *inputQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
}

// hangupForeground tells the program running in the foreground that its
// terminal is going away. Closing the PTY alone signals only the session
// leader, which is su, and su ignores it. An idle shell needs no signal: it
// reads end-of-file, saves its history and leaves background jobs running.
func hangupForeground(ch *channel) {
	if ch.proc == nil {
		return
	}
	raw, err := ch.ptyFile.SyscallConn()
	if err != nil {
		return
	}
	var pgrp int32
	var errno syscall.Errno
	_ = raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGPGRP, uintptr(unsafe.Pointer(&pgrp)))
	})
	if errno != 0 || pgrp <= 1 || parentPID(int(pgrp)) == ch.proc.Pid {
		return
	}
	_ = syscall.Kill(-int(pgrp), syscall.SIGHUP)
}

// parentPID returns 0 when the process is gone.
func parentPID(pid int) int {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	// "pid (name) state ppid …"; the name may contain anything.
	fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}
