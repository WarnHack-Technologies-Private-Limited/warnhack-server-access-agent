package helper

import (
	"errors"
	"testing"
	"time"
)

// Session 0 is where the service lives, and it has no desktop. Launching a helper there is
// always a mistake, and it must be caught at validation rather than producing a process that
// silently captures nothing — which reads like a capture bug, not a launch bug.
func TestValidateRejectsSessionZero(t *testing.T) {
	err := Options{SessionID: 0, ExePath: `C:\helper.exe`}.Validate()
	if err == nil {
		t.Fatal("Validate accepted session 0")
	}
	if !contains(err.Error(), "session 0") {
		t.Errorf("error = %v, want it to name session 0", err)
	}
}

func TestValidateRequiresAbsoluteExePath(t *testing.T) {
	for _, p := range []string{"helper.exe", `sub\helper.exe`, "/usr/bin/helper", "C:helper.exe", ""} {
		if err := (Options{SessionID: 2, ExePath: p}).Validate(); err == nil {
			t.Errorf("Validate accepted the non-absolute path %q", p)
		}
	}
}

func TestValidateAcceptsGoodOptions(t *testing.T) {
	good := []string{
		`C:\Program Files\WarnHack\helper.exe`,
		`c:/ProgramData/WarnHack/helper.exe`,
		`\\server\share\helper.exe`,
	}
	for _, p := range good {
		if err := (Options{SessionID: 2, ExePath: p}).Validate(); err != nil {
			t.Errorf("Validate rejected %q: %v", p, err)
		}
	}
}

// Without an explicit desktop the created process gets no desktop association, and every
// capture and input call then fails looking like a permissions problem.
func TestDesktopDefaultsToTheInteractiveDesktop(t *testing.T) {
	if got := (Options{}).DesktopOrDefault(); got != `winsta0\default` {
		t.Errorf("DesktopOrDefault() = %q, want winsta0\\default", got)
	}
	if got := (Options{Desktop: `winsta0\winlogon`}).DesktopOrDefault(); got != `winsta0\winlogon` {
		t.Errorf("an explicit desktop was overridden: %q", got)
	}
}

// The remedy for ErrPrivilegeNotHeld is specific and non-obvious — run as LocalSystem, since
// an elevated Administrator does not hold SeTcbPrivilege. The message has to say so.
func TestPrivilegeErrorNamesTheRemedy(t *testing.T) {
	if !contains(ErrPrivilegeNotHeld.Error(), "LocalSystem") {
		t.Errorf("ErrPrivilegeNotHeld = %q, should name LocalSystem as the remedy", ErrPrivilegeNotHeld)
	}
	if !contains(ErrPrivilegeNotHeld.Error(), "SeTcbPrivilege") {
		t.Errorf("ErrPrivilegeNotHeld = %q, should name the privilege", ErrPrivilegeNotHeld)
	}
}

// "Nobody is logged on" is a normal state, not a fault. It must be distinguishable from a
// privilege problem so the supervisor waits instead of giving up.
func TestNoUserTokenIsDistinctFromPrivilegeError(t *testing.T) {
	if errors.Is(ErrNoUserToken, ErrPrivilegeNotHeld) {
		t.Error("ErrNoUserToken and ErrPrivilegeNotHeld must be distinguishable")
	}
}

func TestRestartDelayBacksOffAndCaps(t *testing.T) {
	first := RestartDelay(0)
	if first != MinRestartInterval {
		t.Errorf("RestartDelay(0) = %v, want %v", first, MinRestartInterval)
	}

	// Strictly increasing until the cap.
	prev := first
	for n := 1; n < 10; n++ {
		d := RestartDelay(n)
		if d < prev {
			t.Errorf("RestartDelay(%d) = %v went backwards from %v", n, d, prev)
		}
		if d > MaxRestartInterval {
			t.Fatalf("RestartDelay(%d) = %v exceeds the cap %v", n, d, MaxRestartInterval)
		}
		prev = d
	}
	if RestartDelay(100) != MaxRestartInterval {
		t.Errorf("RestartDelay(100) = %v, want the cap %v", RestartDelay(100), MaxRestartInterval)
	}
}

func TestRestartDelayHandlesNegativeInput(t *testing.T) {
	if got := RestartDelay(-5); got != MinRestartInterval {
		t.Errorf("RestartDelay(-5) = %v, want %v", got, MinRestartInterval)
	}
}

// A helper that exits immediately and repeatedly must not spin. The floor is what prevents
// a broken helper from burning CPU on a host that is already in trouble.
func TestRestartDelayNeverZero(t *testing.T) {
	for n := -1; n < 20; n++ {
		if RestartDelay(n) <= 0 {
			t.Fatalf("RestartDelay(%d) is not positive", n)
		}
	}
}

func TestWasHealthy(t *testing.T) {
	if WasHealthy(HealthyRuntime - time.Second) {
		t.Error("a run shorter than HealthyRuntime counted as healthy")
	}
	if !WasHealthy(HealthyRuntime) {
		t.Error("a run of exactly HealthyRuntime should count as healthy")
	}
	if !WasHealthy(10 * time.Minute) {
		t.Error("a long run should count as healthy")
	}
}

func TestPathCheckKeepsWindowsSemanticsOffWindows(t *testing.T) {
	// Compiled on Linux for these tests, so filepath.IsAbs would be exactly backwards.
	if !isAbsWindowsPath(`C:\x.exe`) {
		t.Error(`C:\x.exe should be absolute on any build platform`)
	}
	if isAbsWindowsPath("/usr/bin/x") {
		t.Error("a POSIX path must not count as absolute Windows")
	}
	if isAbsWindowsPath(`\single`) {
		t.Error("a single leading backslash is drive-relative")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}
