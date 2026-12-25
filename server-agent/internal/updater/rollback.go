package updater

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// An update is on trial until the new version has held a gateway connection.
// The previous binary is kept next to it, and put back when the new one keeps
// crashing or cannot connect: with no terminal, nobody could fix it remotely.

const (
	// maxTrialStarts stays below the unit's StartLimitBurst (5 in 60s), after
	// which systemd would give up on the agent altogether.
	maxTrialStarts = 3
	trialPeriod    = 15 * time.Minute
	// rejectedFor is how long a rolled-back version is not tried again.
	rejectedFor = 24 * time.Hour
)

type trial struct {
	Version  string    `json:"version"`
	Starts   int       `json:"starts"`
	Rejected time.Time `json:"rejected,omitempty"`
}

func backupPath(execPath string) string { return execPath + ".bak" }
func trialPath(execPath string) string  { return execPath + ".trial" }

func readTrial(execPath string) (trial, bool) {
	var t trial
	raw, err := os.ReadFile(trialPath(execPath))
	return t, err == nil && json.Unmarshal(raw, &t) == nil
}

func writeTrial(execPath string, t trial) error {
	raw, _ := json.Marshal(t)
	return os.WriteFile(trialPath(execPath), raw, 0644)
}

func resolvedExecutable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// CheckTrial runs once at startup. It rolls back a version that keeps
// restarting, and starts the clock on one that is running but not connected.
func CheckTrial() {
	execPath, err := resolvedExecutable()
	if err != nil {
		return
	}
	if !countStart(execPath, Version) {
		return
	}
	if t, _ := readTrial(execPath); t.Starts >= maxTrialStarts {
		slog.Error("This version keeps restarting, restoring the previous one", "version", Version, "starts", t.Starts)
		if rollback(execPath) == nil {
			os.Exit(1) // systemd starts the restored binary
		}
		return
	}
	time.AfterFunc(trialPeriod, func() {
		if t, ok := readTrial(execPath); !ok || !t.Rejected.IsZero() {
			return
		}
		slog.Error("This version could not hold a gateway connection, restoring the previous one", "version", Version)
		if rollback(execPath) == nil {
			restartService()
		}
	})
}

// countStart records a start of the version on trial; false if there is none.
func countStart(execPath, version string) bool {
	t, ok := readTrial(execPath)
	if !ok || !t.Rejected.IsZero() || t.Version != version {
		return false
	}
	t.Starts++
	return writeTrial(execPath, t) == nil
}

// ConfirmTrial accepts the running version. Called once it has stayed connected.
func ConfirmTrial() {
	execPath, err := resolvedExecutable()
	if err != nil {
		return
	}
	if t, ok := readTrial(execPath); ok && t.Rejected.IsZero() && t.Version == Version {
		os.Remove(trialPath(execPath))
		slog.Info("Update confirmed", "version", Version)
	}
}

func rollback(execPath string) error {
	t, _ := readTrial(execPath)
	if err := os.Rename(backupPath(execPath), execPath); err != nil {
		slog.Error("Rollback failed", "error", err)
		os.Remove(trialPath(execPath)) // nothing to go back to: do not try again on every start
		return err
	}
	t.Rejected = time.Now()
	return writeTrial(execPath, t)
}

// rejected reports whether version was rolled back recently.
func rejected(execPath, version string) bool {
	t, ok := readTrial(execPath)
	return ok && t.Version == version && !t.Rejected.IsZero() && time.Since(t.Rejected) < rejectedFor
}
