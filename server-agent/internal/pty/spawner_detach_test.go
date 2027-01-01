// ============================================================
// Detached-shell bookkeeping — tunnel drops and the per-user limit
// ============================================================
// When the gateway tunnel drops, every shell keeps running but nobody is
// attached to it. Those orphans used to count against maxPerUser until the
// 2h idle reaper, so a user hit "per-user session limit reached" after a
// gateway restart. These tests pin: tunnel loss marks shells detached, a
// resume re-attaches, and the oldest detached shell is evicted to make room.
// ============================================================

package pty

import (
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// fakeChannel registers a channel backed by a real child process and a pipe
// (instead of a PTY) so teardown has something real to close and signal.
func fakeChannel(t *testing.T, s *Spawner, id uint32, userID string) *channel {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	t.Cleanup(func() {
		w.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	ch := &channel{ptyFile: r, proc: cmd.Process, lastActive: time.Now(), scrollback: make([]byte, 64), readDone: make(chan struct{}), exited: make(chan struct{})}
	s.mu.Lock()
	s.channels[id] = ch
	s.mu.Unlock()
	s.userMu.Lock()
	s.channelUser[id] = userID
	s.userChannels[userID]++
	s.userMu.Unlock()
	return ch
}

func newTestSpawner(onClose func(uint32)) *Spawner {
	return &Spawner{
		maxChannels:            10,
		maxPerUser:             2,
		onData:                 func(uint32, []byte) {},
		onClose:                onClose,
		channels:               make(map[uint32]*channel),
		channelOutputOverrides: make(map[uint32]func(uint32, []byte)),
		channelUser:            make(map[uint32]string),
		channelSession:         make(map[uint32]string),
		userChannels:           make(map[string]int),
	}
}

func TestMarkAllDetachedAndResumeReattach(t *testing.T) {
	s := newTestSpawner(func(uint32) {})
	ch := fakeChannel(t, s, 1, "u1")

	s.MarkAllDetached()
	if ch.detachedAt.IsZero() {
		t.Fatal("tunnel loss must mark the shell detached")
	}

	var replayed []byte
	if !s.ReplayScrollback(1, func(b []byte) { replayed = b }) {
		t.Fatal("ReplayScrollback must succeed for a live channel")
	}
	if !ch.detachedAt.IsZero() {
		t.Fatal("a resumed shell must be attached again")
	}
	if replayed != nil {
		t.Fatalf("no output yet, want nil replay, got %q", replayed)
	}
}

func TestEvictsOldestDetachedShellAtPerUserLimit(t *testing.T) {
	var mu sync.Mutex
	var closed []uint32
	s := newTestSpawner(func(id uint32) { mu.Lock(); closed = append(closed, id); mu.Unlock() })

	older := fakeChannel(t, s, 1, "u1")
	newer := fakeChannel(t, s, 2, "u1")
	older.detachedAt = time.Now().Add(-time.Hour)
	newer.detachedAt = time.Now()

	s.mu.Lock()
	evicted := s.evictDetachedLocked("u1")
	s.mu.Unlock()
	if !evicted {
		t.Fatal("expected a detached shell to be evicted")
	}

	s.mu.RLock()
	_, olderLeft := s.channels[1]
	_, newerLeft := s.channels[2]
	s.mu.RUnlock()
	if olderLeft || !newerLeft {
		t.Fatalf("must evict the OLDEST detached shell (older left=%v, newer left=%v)", olderLeft, newerLeft)
	}
	s.userMu.Lock()
	count := s.userChannels["u1"]
	s.userMu.Unlock()
	if count != 1 {
		t.Fatalf("per-user count must drop to 1, got %d", count)
	}

	// The gateway is told the evicted channel closed.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(closed)
		mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(closed) != 1 || closed[0] != 1 {
		t.Fatalf("want onClose(1), got %v", closed)
	}
}

func TestNeverEvictsAttachedShells(t *testing.T) {
	s := newTestSpawner(func(uint32) {})
	fakeChannel(t, s, 1, "u1")
	fakeChannel(t, s, 2, "u1")

	s.mu.Lock()
	evicted := s.evictDetachedLocked("u1")
	s.mu.Unlock()
	if evicted {
		t.Fatal("attached shells must never be evicted")
	}
}
