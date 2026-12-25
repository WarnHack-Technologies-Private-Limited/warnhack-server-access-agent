package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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

func serve(t *testing.T, binary, sum string) {
	t.Helper()
	name := fmt.Sprintf("warnhack-local-agent-%s-%s", runtime.GOOS, runtime.GOARCH)
	if sum == "" {
		h := sha256.Sum256([]byte(binary))
		sum = hex.EncodeToString(h[:])
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/checksums.txt" {
			fmt.Fprintf(w, "%s  %s\n", sum, name)
			return
		}
		fmt.Fprint(w, binary)
	}))
	old := downloadURL
	downloadURL = srv.URL
	t.Cleanup(func() { srv.Close(); downloadURL = old })
}

func script(version string) string {
	return "#!/bin/sh\necho warnhack-local-agent " + version + "\n"
}

// The real installation path. It used to install whatever was downloaded.
func TestApply(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(p, []byte(script("1.0.0")), 0755); err != nil {
		t.Fatal(err)
	}
	restarts, warnings := 0, 0
	oldRestart, oldExec, oldMarker := restart, currentExecutable, lastUpdateFile
	restart = func() { restarts++ }
	currentExecutable = func() (string, error) { return p, nil }
	lastUpdateFile = filepath.Join(t.TempDir(), "marker")
	t.Cleanup(func() { restart, currentExecutable, lastUpdateFile = oldRestart, oldExec, oldMarker })

	host := Host{Busy: func() bool { return true }, Warn: func(string) { warnings++ }}
	release := versionInfo{Version: "2.0.0"}
	installed := func() string { b, _ := os.ReadFile(p); return string(b) }

	for name, c := range map[string]struct{ body, sum string }{
		"wrong checksum": {script("2.0.0"), strings.Repeat("0", 64)},
		"wrong version":  {script("1.9.0"), ""},
		"does not run":   {"#!/bin/sh\nexit 3\n", ""},
	} {
		serve(t, c.body, c.sum)
		if err := apply(release, true, host); err == nil || installed() != script("1.0.0") {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
	serve(t, script("2.0.0"), "")
	if err := apply(release, false, host); !errors.Is(err, errBusy) || installed() != script("1.0.0") {
		t.Fatalf("updated with a terminal open: %v", err)
	}
	if err := apply(release, true, host); err != nil || installed() != script("2.0.0") || restarts != 1 || warnings != 1 {
		t.Fatalf("err=%v restarts=%d warnings=%d", err, restarts, warnings)
	}
	if left, _ := os.ReadDir(filepath.Dir(p)); len(left) != 1 {
		t.Fatalf("left behind: %v", left)
	}
}
