package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// An unrequested stop must be followed by a restart within 30 seconds.
// The delay has to be under that ceiling, not equal to it, or a restart lands exactly on
// the boundary and any scheduling jitter puts it outside.
func TestRestartDelayIsWellUnderTheThirtySecondCeiling(t *testing.T) {
	if RestartDelay >= 30*time.Second {
		t.Fatalf("RestartDelay = %v, must be under the 30s ceiling", RestartDelay)
	}
	if RestartDelay > 10*time.Second {
		t.Errorf("RestartDelay = %v; leaves little margin for SCM scheduling jitter", RestartDelay)
	}
}

func TestStopTimeoutIsShort(t *testing.T) {
	// A long stop just delays the restart while a user watches a frozen desktop; the
	// viewer reconnects in under a second anyway.
	if StopTimeout > 30*time.Second {
		t.Errorf("StopTimeout = %v, too long for an interactive session", StopTimeout)
	}
}

// The SCM starts a service with no working directory and no PATH lookup, so a relative
// executable path fails at start time with an error that points nowhere useful. Catch it
// at install time instead.
func TestValidateRequiresAnAbsoluteExePath(t *testing.T) {
	rejected := []string{
		"agent.exe",
		`bin\agent.exe`,
		`.\agent.exe`,
		"C:agent.exe", // drive-relative, not absolute
		"/usr/local/bin/agent",
	}
	for _, p := range rejected {
		cfg := DefaultConfig(p)
		err := cfg.Validate()
		if err == nil {
			t.Errorf("Validate accepted the non-absolute path %q", p)
			continue
		}
		if !strings.Contains(err.Error(), "absolute") {
			t.Errorf("path %q: error = %v, want it to mention absoluteness", p, err)
		}
	}
}

func TestValidateAcceptsAbsoluteWindowsPaths(t *testing.T) {
	accepted := []string{
		`C:\Program Files\WarnHack\wh-windows-agent.exe`,
		`c:/ProgramData/WarnHack/agent.exe`,
		`D:\agent.exe`,
		`\\fileserver\share\agent.exe`, // UNC
	}
	for _, p := range accepted {
		if err := DefaultConfig(p).Validate(); err != nil {
			t.Errorf("Validate rejected the absolute path %q: %v", p, err)
		}
	}
}

func TestValidateRequiresNameAndPath(t *testing.T) {
	if err := (Config{ExePath: `C:\a.exe`}).Validate(); err == nil {
		t.Error("Validate accepted an empty service name")
	}
	if err := (Config{Name: "X"}).Validate(); err == nil {
		t.Error("Validate accepted an empty executable path")
	}
}

// The path check must behave the same when this package is compiled on Linux for tests as
// it does on Windows, which is why it does not use filepath.IsAbs — on Linux that would
// reject C:\... and accept /foo, exactly backwards.
func TestPathCheckIsWindowsSemanticsOnEveryPlatform(t *testing.T) {
	if !isAbsWindowsPath(`C:\x.exe`) {
		t.Error(`C:\x.exe should be absolute regardless of build platform`)
	}
	if isAbsWindowsPath("/usr/bin/x") {
		t.Error("a POSIX path must not count as an absolute Windows path")
	}
	if !isAbsWindowsPath(`\\host\share\x.exe`) {
		t.Error("a UNC path should be absolute")
	}
	if isAbsWindowsPath(`\single\leading`) {
		t.Error("a single leading backslash is drive-relative, not absolute")
	}
	if isAbsWindowsPath("") {
		t.Error("the empty string is not absolute")
	}
	if isAbsWindowsPath("1:\\x") {
		t.Error("a non-letter drive designator is not absolute")
	}
}

// The service has to run after a boot without an
// interactive logon, which needs automatic start.
func TestDefaultConfigStartsAutomatically(t *testing.T) {
	cfg := DefaultConfig(`C:\agent.exe`)
	if !cfg.Automatic {
		t.Error("DefaultConfig must start automatically, to run after a boot")
	}
}

// Without the flag the binary would try to run interactively under the SCM, fail to report
// status, and be killed after the start timeout.
func TestDefaultConfigPassesTheServiceFlag(t *testing.T) {
	cfg := DefaultConfig(`C:\agent.exe`)
	found := false
	for _, a := range cfg.Args {
		if a == "--service" {
			found = true
		}
	}
	if !found {
		t.Errorf("Args = %v, want --service so the binary knows the SCM started it", cfg.Args)
	}
}

func TestDefaultConfigNames(t *testing.T) {
	cfg := DefaultConfig(`C:\agent.exe`)
	if cfg.Name != Name || cfg.DisplayName != DisplayName {
		t.Errorf("names = %q/%q, want %q/%q", cfg.Name, cfg.DisplayName, Name, DisplayName)
	}
	// The description is operator-facing in services.msc; the "no listening port" claim is
	// the product invariant worth stating there.
	if !strings.Contains(cfg.Description, "outbound") {
		t.Errorf("Description should state the outbound-only posture, got %q", cfg.Description)
	}
}

func TestRunnerFuncAdaptsAFunction(t *testing.T) {
	sentinel := errors.New("boom")
	r := RunnerFunc(func(ctx context.Context) error { return sentinel })
	if err := r.Run(context.Background()); !errors.Is(err, sentinel) {
		t.Errorf("Run returned %v, want the sentinel", err)
	}
}

// A Runner must return when its context is cancelled, or the SCM's stop request hangs in
// StopPending and the service becomes unkillable without a reboot.
func TestRunnerFuncObservesContextCancellation(t *testing.T) {
	started := make(chan struct{})
	r := RunnerFunc(func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	<-started
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after its context was cancelled")
	}
}

func TestSentinelErrorsAreDistinct(t *testing.T) {
	if errors.Is(ErrNotInstalled, ErrAlreadyInstalled) {
		t.Error("ErrNotInstalled and ErrAlreadyInstalled must be distinguishable")
	}
}

func TestFailureResetPeriodIsLongEnoughToEscalate(t *testing.T) {
	// If the reset period were short, a service crashing every few minutes would look
	// healthy to the SCM and never escalate past the first restart action.
	if FailureResetPeriod < time.Hour {
		t.Errorf("FailureResetPeriod = %v, too short for repeated failures to escalate", FailureResetPeriod)
	}
}
