package updater

import (
	"errors"
	"log/slog"
	"time"
)

// Installing an update restarts the agent, which ends every Local terminal. An
// update therefore waits until none is open, but never longer than maxDefer: an
// idle terminal must not be able to hold back a security fix.
//
// Keep in step with server-agent/internal/updater/defer.go.

const (
	maxDefer = 24 * time.Hour
	// notice is how long before the restart open terminals are warned.
	notice   = 5 * time.Minute
	busyPoll = time.Minute
)

// errBusy means work started while the update was being downloaded.
var errBusy = errors.New("a terminal or command is active")

// Host tells the updater about the work a restart would end.
type Host struct {
	// Busy reports whether a terminal is open.
	Busy func() bool
	// Warn shows a message in every open terminal.
	Warn func(message string)
}

func (h Host) busy() bool { return h.Busy != nil && h.Busy() }

func (h Host) warn(message string) {
	if h.Warn != nil {
		h.Warn(message)
	}
}

// waiting is the state of an automatic update between two steps. since is not
// tied to a version, so frequent releases cannot restart the clock.
type waiting struct {
	release   versionInfo
	checkedAt time.Time
	since     time.Time
	warnedAt  time.Time
}

// scheduler decides when an available update is installed.
type scheduler struct {
	waiting
	interval time.Duration
	busy     func() bool
	warn     func(message string)
	now      func() time.Time
	// check returns the release to install, or an empty one.
	check func() (versionInfo, error)
	// apply installs and restarts. Without force it gives up with errBusy.
	apply func(r versionInfo, force bool) error
}

// step does what is due and returns how long to wait before the next step.
func (s *scheduler) step() time.Duration {
	now := s.now()
	if s.release.Version == "" || now.Sub(s.checkedAt) >= s.interval {
		release, err := s.check()
		switch {
		case err == nil && release.Version == "":
			s.waiting = waiting{} // nothing to install (any more)
			return s.interval
		case err == nil:
			s.release = release
		case s.release.Version == "":
			slog.Debug("Update check failed", "error", err)
			return s.interval
		}
		s.checkedAt = now
	}

	limit := maxDefer
	if s.release.Urgent {
		limit = notice
	}
	force := false
	if s.busy() {
		if s.since.IsZero() {
			s.since = now
			slog.Info("Update waits for open terminals",
				"version", s.release.Version, "atMost", limit)
		}
		if now.Sub(s.since) < limit-notice {
			return busyPoll
		}
		if s.warnedAt.IsZero() {
			s.warnedAt = now
			s.warn("The WarnHack local agent restarts in 5 minutes to install an update. This terminal will close, so please save your work.")
		}
		if now.Sub(s.warnedAt) < notice {
			return busyPoll
		}
		force = true
	}

	switch err := s.apply(s.release, force); {
	case errors.Is(err, errBusy):
		return busyPoll
	case err != nil:
		slog.Error("Auto-update failed", "error", err)
		// Keep since, so that the next attempt does not wait another day.
		s.release, s.warnedAt = versionInfo{}, time.Time{}
	default:
		s.waiting = waiting{}
	}
	return s.interval
}

// announce makes a check that finds nothing to install, but writes each new
// version to the log once. An urgent release is no exception: who turned
// automatic updates off decides about every one of them.
func announce(check func() (versionInfo, error)) func() (versionInfo, error) {
	told := ""
	return func() (versionInfo, error) {
		release, err := check()
		if err == nil && release.Version != "" && release.Version != told {
			told = release.Version
			slog.Warn("A new version is available. It is not installed automatically. To install it: warnhack-local-agent --update",
				"version", release.Version, "urgent", release.Urgent)
		}
		return versionInfo{}, err
	}
}
