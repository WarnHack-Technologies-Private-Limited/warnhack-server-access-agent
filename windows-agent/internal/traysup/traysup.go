// Package traysup keeps a status-tray process running in every signed-in Windows session.
//
// The agent service runs as SYSTEM in session 0, which has no desktop, so it cannot show the
// tray itself. This supervisor launches the agent again with --tray inside each user session
// (the same mechanism the capture helper uses), notices when a tray exits — the user killed it,
// or logged off — and starts it again, so the indicator cannot be permanently dismissed while
// someone could be watching. On non-Windows builds the launch simply fails and nothing runs,
// which keeps the service's wiring identical across platforms.
package traysup

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/helper"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/winsession"
)

// pollInterval is how often sessions are reconciled. A new logon gets its tray within this long,
// which is imperceptible for a status icon.
const pollInterval = 10 * time.Second

// minRelaunch throttles a tray that keeps exiting, so a crash-looping or repeatedly-killed tray
// is retried on a sane cadence rather than spun.
const minRelaunch = 15 * time.Second

type tray struct {
	proc       *helper.Process
	launchedAt time.Time
	alive      bool
}

// Supervisor launches and watches the trays. One per service.
type Supervisor struct {
	exePath string
	log     *slog.Logger

	// mu guards trays and each tray's alive flag: reconcile runs on Run's goroutine while a
	// per-tray watcher goroutine clears alive on exit.
	mu    sync.Mutex
	trays map[uint32]*tray // by Windows session id
	done  chan struct{}
}

// New builds a Supervisor that launches exePath (the agent binary) with --tray.
func New(exePath string, log *slog.Logger) *Supervisor {
	if log == nil {
		log = slog.Default()
	}
	return &Supervisor{exePath: exePath, log: log, trays: map[uint32]*tray{}, done: make(chan struct{})}
}

// Run reconciles until ctx is cancelled, then stops every tray it started.
func (s *Supervisor) Run(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	s.reconcile()
	for {
		select {
		case <-ctx.Done():
			s.stopAll()
			return
		case <-ticker.C:
			s.reconcile()
		}
	}
}

func (s *Supervisor) reconcile() {
	sessions, err := winsession.Enumerate()
	if err != nil {
		// Off Windows, or a transient failure: nothing to do but try again next tick.
		s.log.Debug("tray supervisor could not enumerate sessions", "error", err.Error())
		return
	}

	want := map[uint32]bool{}
	for _, sess := range sessions {
		if interactiveWithUser(sess) {
			want[sess.ID] = true
			s.ensure(sess)
		}
	}
	// Drop trays for sessions that are gone (logoff): terminate the handle if it is somehow still
	// around and forget it.
	s.mu.Lock()
	for id, tr := range s.trays {
		if !want[id] {
			if tr.proc != nil {
				_ = tr.proc.Terminate()
				tr.proc.Close()
			}
			delete(s.trays, id)
			s.log.Info("stopped status tray for a closed session", "winSession", id)
		}
	}
	s.mu.Unlock()
}

// ensure launches a tray for one session if there is not already a live one, honouring the
// relaunch throttle.
func (s *Supervisor) ensure(sess winsession.Session) {
	s.mu.Lock()
	if tr := s.trays[sess.ID]; tr != nil {
		if tr.alive || time.Since(tr.launchedAt) < minRelaunch {
			s.mu.Unlock()
			return // alive, or exited too recently to retry yet
		}
	}
	s.mu.Unlock()

	proc, err := helper.Launch(helper.Options{
		SessionID: sess.ID,
		ExePath:   s.exePath,
		Args:      []string{"--tray"},
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		// ErrNoUserToken is normal between logon states; log the rest at debug so a non-Windows
		// build or a momentarily tokenless session does not spam the log.
		s.log.Debug("could not launch status tray", "winSession", sess.ID, "error", err.Error())
		s.trays[sess.ID] = &tray{launchedAt: time.Now()}
		return
	}
	tr := &tray{proc: proc, launchedAt: time.Now(), alive: true}
	s.trays[sess.ID] = tr
	s.log.Info("launched status tray", "winSession", sess.ID, "pid", proc.PID, "user", sess.User)

	// Watch for exit so the next reconcile relaunches it.
	go func() {
		_, _ = proc.Wait()
		s.mu.Lock()
		tr.alive = false
		s.mu.Unlock()
	}()
}

func (s *Supervisor) stopAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, tr := range s.trays {
		if tr.proc != nil {
			_ = tr.proc.Terminate()
			tr.proc.Close()
		}
		delete(s.trays, id)
	}
}

// interactiveWithUser reports whether a session has a signed-in user and a real desktop to show
// a tray on. Session 0 is the service session and is always excluded.
func interactiveWithUser(s winsession.Session) bool {
	if s.ID == 0 || s.User == "" {
		return false
	}
	return s.State == winsession.StateActive || s.State == winsession.StateConnected
}
