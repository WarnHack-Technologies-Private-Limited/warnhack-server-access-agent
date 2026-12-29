package updater

import (
	"bufio"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// world is a scheduler on a clock the test controls.
type world struct {
	scheduler
	clock    time.Time
	isBusy   bool
	latest   versionInfo
	checkErr error
	applyErr error
	applied  []bool // force, per installation
	warnings int
	checks   int
}

func newWorld() *world {
	w := &world{clock: time.Unix(1_800_000_000, 0), latest: versionInfo{Version: "2.0.0"}}
	w.scheduler = scheduler{
		interval: time.Hour,
		busy:     func() bool { return w.isBusy },
		warn:     func(string) { w.warnings++ },
		now:      func() time.Time { return w.clock },
		check:    func() (versionInfo, error) { w.checks++; return w.latest, w.checkErr },
		apply: func(_ versionInfo, force bool) error {
			if w.applyErr == nil {
				w.applied = append(w.applied, force)
			}
			return w.applyErr
		},
	}
	return w
}

// run steps the scheduler for d, or until an update was installed.
func (w *world) run(d time.Duration) (elapsed time.Duration) {
	start := w.clock
	for w.clock.Sub(start) < d && len(w.applied) == 0 {
		w.clock = w.clock.Add(w.step())
	}
	return w.clock.Sub(start)
}

func TestUpdateWhenIdle(t *testing.T) {
	w := newWorld()
	w.step()
	if len(w.applied) != 1 || w.applied[0] || w.warnings != 0 {
		t.Fatalf("applied=%v warnings=%d", w.applied, w.warnings)
	}
}

func TestUpdateWaitsForWork(t *testing.T) {
	w := newWorld()
	w.isBusy = true
	w.run(6 * time.Hour)
	if len(w.applied) != 0 || w.warnings != 0 {
		t.Fatalf("a running terminal was interrupted: applied=%v warnings=%d", w.applied, w.warnings)
	}
	if w.checks > 7 {
		t.Errorf("%d version checks in 6 hours", w.checks)
	}
	w.isBusy = false
	if took := w.run(time.Hour); len(w.applied) != 1 || w.applied[0] || took > busyPoll+time.Hour {
		t.Fatalf("not installed once idle: applied=%v after %s", w.applied, took)
	}
}

// Whatever keeps the agent busy, a security fix gets installed.
func TestUpdateIsNeverBlockedForGood(t *testing.T) {
	w := newWorld()
	w.isBusy = true
	releases := 0
	var warnedAfter time.Duration
	start := w.clock
	for len(w.applied) == 0 && w.clock.Sub(start) < 48*time.Hour {
		// A new release every hour must not restart the clock.
		if h := int(w.clock.Sub(start) / time.Hour); h > releases {
			releases = h
			w.latest.Version = "2.0." + strings.Repeat("1", 1+h%5)
		}
		w.clock = w.clock.Add(w.step())
		if w.warnings == 1 && warnedAfter == 0 {
			warnedAfter = w.clock.Sub(start)
		}
	}
	if len(w.applied) != 1 || !w.applied[0] {
		t.Fatalf("not forced: %v", w.applied)
	}
	total := w.clock.Sub(start) - w.interval // the step after installing waits an interval
	if total < maxDefer-2*busyPoll || total > maxDefer+2*busyPoll {
		t.Errorf("installed after %s, want about %s", total, maxDefer)
	}
	if w.warnings != 1 || total-warnedAfter < notice-2*busyPoll {
		t.Errorf("warnings=%d, %s before the restart", w.warnings, total-warnedAfter)
	}
}

func TestUrgentUpdateOnlyGivesNotice(t *testing.T) {
	w := newWorld()
	w.isBusy = true
	w.latest.Urgent = true
	if took := w.run(time.Hour) - w.interval; len(w.applied) != 1 || w.warnings != 1 || took > notice+busyPoll {
		t.Fatalf("applied=%v warnings=%d after %s", w.applied, w.warnings, took)
	}
}

func TestUpdateRetries(t *testing.T) {
	w := newWorld()
	w.isBusy = true
	w.run(maxDefer - time.Hour)
	w.applyErr = errors.New("disk full")
	w.run(3 * time.Hour)
	w.applyErr = nil
	if took := w.run(24*time.Hour) - w.interval; len(w.applied) != 1 || took > w.interval+notice+2*busyPoll {
		t.Fatalf("after a failed attempt: applied=%v after %s", w.applied, took)
	}

	// Work that starts during the download is not interrupted either.
	w = newWorld()
	w.applyErr = errBusy
	if d := w.step(); d != busyPoll || w.release.Version == "" {
		t.Fatalf("wait %s, release %q", d, w.release.Version)
	}

	// A release that was taken back is forgotten.
	w = newWorld()
	w.isBusy = true
	w.run(2 * time.Hour)
	w.latest = versionInfo{}
	w.run(2 * time.Hour)
	if w.release.Version != "" || !w.since.IsZero() {
		t.Fatalf("still waiting for %q", w.release.Version)
	}

	// An unreachable backend does not forget a waiting update.
	w = newWorld()
	w.isBusy = true
	w.step()
	w.checkErr = errors.New("offline")
	w.run(3 * time.Hour)
	w.isBusy = false
	w.step()
	if len(w.applied) != 1 {
		t.Fatal("the waiting update was lost")
	}
}

// The real installation path: automatic gives way to work, a request does not.
func TestApplyBusyAndOverride(t *testing.T) {
	p := installed(t)
	publish(t, "2.0.0", script("2.0.0"), "")
	restarts, warnings := 0, 0
	oldRestart, oldExec, oldMarker := restart, currentExecutable, lastUpdateFile
	restart = func() { restarts++ }
	currentExecutable = func() (string, error) { return p, nil }
	lastUpdateFile = filepath.Join(t.TempDir(), "marker")
	t.Cleanup(func() { restart, currentExecutable, lastUpdateFile = oldRestart, oldExec, oldMarker })

	host := Host{Busy: func() bool { return true }, Warn: func(string) { warnings++ }}
	release := versionInfo{Version: "2.0.0"}
	if err := apply(release, false, host); !errors.Is(err, errBusy) {
		t.Fatalf("err = %v", err)
	}
	if content(t, p) != script("1.0.0") || restarts != 0 {
		t.Fatal("a busy agent was updated")
	}
	if err := apply(release, true, host); err != nil {
		t.Fatal(err)
	}
	if content(t, p) != script("2.0.0") || restarts != 1 || warnings != 1 {
		t.Fatalf("override: restarts=%d warnings=%d", restarts, warnings)
	}
}

func TestUnitProcesses(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/warnhack-server-agent.service\n":                 "/sys/fs/cgroup/system.slice/warnhack-server-agent.service/cgroup.procs",
		"4:cpu:/a.service\n1:name=systemd:/system.slice/x.service\n0::/\n": "/sys/fs/cgroup/systemd/system.slice/x.service/cgroup.procs",
		"0::/user.slice/user-1000.slice/session-2.scope\n":                 "", // started by hand
		"0::/\n": "", // container
	} {
		if got := unitProcsFile(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	if listsOtherPID(bufio.NewScanner(strings.NewReader("12\n")), 12) || !listsOtherPID(bufio.NewScanner(strings.NewReader("12\n13\n")), 12) {
		t.Error("other processes in the unit not told apart from the agent")
	}
}
