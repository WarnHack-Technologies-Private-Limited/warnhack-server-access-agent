package updater

import (
	"bufio"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Installing an update restarts the service, which ends every shell and command
// it started. An automatic update therefore waits until nothing is running, but
// never longer than maxDefer: an idle terminal must not be able to hold back a
// security fix.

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
	// Busy reports whether a shell, command or file transfer is active.
	Busy func() bool
	// Warn shows a message in every open terminal.
	Warn func(message string)

	// An update can also leave terminals open: the new version goes on as the
	// same process. It is used when KeepTerminals is set here or in the release.
	KeepTerminals bool
	// Continue starts the program at path in place of this one, with its
	// terminals. It only returns when that failed.
	Continue func(path string) error
	// BusyInPlace reports work that such an update ends all the same: a command,
	// a file transfer, a Local terminal.
	BusyInPlace func() bool
	// WarnLocal shows a message in the terminals such an update ends.
	WarnLocal func(message string)
}

func (h Host) staysOpen(r versionInfo) bool {
	return h.Continue != nil && (h.KeepTerminals || r.KeepTerminals)
}

func (h Host) busyInPlace() bool { return h.BusyInPlace != nil && h.BusyInPlace() }

func (h Host) warnLocal(message string) {
	if h.WarnLocal != nil {
		h.WarnLocal(message)
	}
}

func (h Host) busy() bool { return h.Busy != nil && h.Busy() || unitHasOtherProcesses() }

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
	host     Host // only for updates that leave terminals open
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
	busy, warn := s.busy, s.warn
	if s.host.staysOpen(s.release) {
		busy, warn = s.host.busyInPlace, s.host.warnLocal
	}
	if busy() {
		if s.since.IsZero() {
			s.since = now
			slog.Info("Update waits for open terminals and running commands",
				"version", s.release.Version, "atMost", limit)
		}
		if now.Sub(s.since) < limit-notice {
			return busyPoll
		}
		if s.warnedAt.IsZero() {
			s.warnedAt = now
			warn("The WarnHack agent on this server restarts in 5 minutes to install an update. This terminal will close, so please save your work.")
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
			slog.Warn("A new version is available. It is not installed automatically. To install it: sudo warnhack-server-agent --update",
				"version", release.Version, "urgent", release.Urgent)
		}
		return versionInfo{}, err
	}
}

// unitHasOtherProcesses reports whether anything besides this process runs in
// the agent's systemd unit: a restart also ends what was left in the background,
// such as a tmux server or a job started from a terminal that is closed by now.
func unitHasOtherProcesses() bool {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return false
	}
	procs := unitProcsFile(string(raw))
	if procs == "" {
		return false
	}
	f, err := os.Open(procs)
	if err != nil {
		return false
	}
	defer f.Close()
	return listsOtherPID(bufio.NewScanner(f), os.Getpid())
}

func listsOtherPID(lines *bufio.Scanner, self int) bool {
	for lines.Scan() {
		if pid, err := strconv.Atoi(strings.TrimSpace(lines.Text())); err == nil && pid != self {
			return true
		}
	}
	return false
}

// unitProcsFile finds the process list of the systemd service this process
// belongs to, from /proc/self/cgroup. It returns "" outside of a service, where
// the group contains processes that a restart of the agent does not touch.
func unitProcsFile(cgroups string) string {
	for _, line := range strings.Split(cgroups, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || !strings.HasSuffix(parts[2], ".service") {
			continue
		}
		switch parts[1] {
		case "": // version 2
			return filepath.Join("/sys/fs/cgroup", parts[2], "cgroup.procs")
		case "name=systemd": // version 1
			return filepath.Join("/sys/fs/cgroup/systemd", parts[2], "cgroup.procs")
		}
	}
	return ""
}
