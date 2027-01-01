package updater

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestEndedByStop(t *testing.T) {
	for script, want := range map[string]bool{"kill -TERM $$": true, "kill -KILL $$": false, "exit 1": false} {
		if got := endedByStop(exec.Command("sh", "-c", script).Run()); got != want {
			t.Errorf("%s: %v", script, got)
		}
	}
	if endedByStop(exec.Command("/does/not/exist").Run()) {
		t.Error("a systemctl that is missing is a failure")
	}
}

// An update that leaves terminals open waits only for what it would end, and
// falls back to a restart when the new version cannot go on.
func TestUpdateThatLeavesTerminalsOpen(t *testing.T) {
	p := installed(t)
	publish(t, "2.0.0", script("2.0.0"), "")
	restarts, went, local := 0, []string{}, 0
	oldRestart, oldExec, oldMarker := restart, currentExecutable, lastUpdateFile
	restart = func() { restarts++ }
	currentExecutable = func() (string, error) { return p, nil }
	lastUpdateFile = filepath.Join(t.TempDir(), "marker")
	t.Cleanup(func() { restart, currentExecutable, lastUpdateFile = oldRestart, oldExec, oldMarker })

	busyInPlace := true
	host := Host{
		Busy:        func() bool { return true }, // a terminal is open
		Warn:        func(string) { t.Error("terminals that stay open were warned") },
		WarnLocal:   func(string) { local++ },
		BusyInPlace: func() bool { return busyInPlace },
		Continue:    func(path string) error { went = append(went, content(t, path)); return errors.New("exec format error") },
	}
	if host.staysOpen(versionInfo{}) || !host.staysOpen(versionInfo{KeepTerminals: true}) {
		t.Fatal("it is off unless the server or the release asks for it")
	}
	host.KeepTerminals = true

	release := versionInfo{Version: "2.0.0"}
	if err := apply(release, false, host); !errors.Is(err, errBusy) || len(went) != 0 {
		t.Fatalf("a running command was cut off: %v", err)
	}
	busyInPlace = false
	if err := apply(release, false, host); err != nil {
		t.Fatal(err)
	}
	if len(went) != 1 || went[0] != script("2.0.0") || local != 1 || restarts != 1 {
		t.Fatalf("went on as %q, warned %d, restarts %d", went, local, restarts)
	}
}

func TestScheduleOfAnUpdateThatLeavesTerminalsOpen(t *testing.T) {
	w := newWorld()
	w.isBusy = true // terminals all day
	inPlace := false
	w.host = Host{KeepTerminals: true, Continue: func(string) error { return nil }, BusyInPlace: func() bool { return inPlace }}
	w.step()
	if len(w.applied) != 1 {
		t.Fatal("waited for terminals that stay open")
	}
	w = newWorld()
	inPlace = true
	w.host = Host{KeepTerminals: true, Continue: func(string) error { return nil }, BusyInPlace: func() bool { return inPlace }}
	if d := w.step(); d != busyPoll || len(w.applied) != 0 {
		t.Fatalf("did not wait for a command: %v %v", d, w.applied)
	}
}
