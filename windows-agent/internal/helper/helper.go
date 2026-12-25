// Package helper launches and supervises the agent's capture helper inside a user session.
//
// This exists because of a measured constraint: a Windows service runs in session 0, and a
// process there cannot capture a desktop. GDI returns "the handle is invalid" and DXGI
// enumerates zero outputs. So the service must launch a second process into a session that
// has a desktop, and keep it alive.
//
// The mechanism is WTSQueryUserToken plus CreateProcessAsUser, which requires SeTcbPrivilege
// — a privilege LocalSystem has and Administrators do not. That is why
// internal/service registers the service as LocalSystem, and it is worth knowing before
// debugging an ERROR_PRIVILEGE_NOT_HELD from an elevated shell that "should" have worked.
//
// This file holds the platform-independent supervision policy so it is testable anywhere.
// The syscalls live in helper_windows.go.
package helper

import (
	"errors"
	"fmt"
	"time"
)

// Supervision timing.
const (
	// MinRestartInterval throttles relaunches. A helper that exits immediately and
	// repeatedly would otherwise spin, burning CPU on a host that is already unhappy.
	MinRestartInterval = 2 * time.Second

	// MaxRestartInterval caps the backoff. Unlike the gateway reconnect schedule in
	// internal/backoff, this is not bounded by a requirement — it exists so a persistently
	// broken helper is retried occasionally rather than never.
	MaxRestartInterval = 30 * time.Second

	// HealthyRuntime is how long a helper must survive before its restart backoff resets.
	// Shorter than this and the helper is considered to be crash-looping.
	HealthyRuntime = 60 * time.Second
)

// Options describes a helper launch.
type Options struct {
	// SessionID is the target session. It must be a session with a logged-on user; see
	// internal/winsession.Select for how it is chosen, and specifically why
	// WTSGetActiveConsoleSessionId is the wrong source for it.
	SessionID uint32
	// ExePath must be absolute.
	ExePath string
	// Args are passed to the helper, excluding argv[0].
	Args []string
	// Desktop is the window station and desktop to attach to.
	//
	// Empty means `winsta0\default`, which is the interactive desktop. This must be set:
	// a process created without it gets no desktop association, and every capture and
	// input call then fails in ways that look like a permissions problem.
	Desktop string
}

// Validate rejects options that would fail at launch or, worse, launch something useless.
func (o Options) Validate() error {
	if o.ExePath == "" {
		return errors.New("executable path is required")
	}
	if !isAbsWindowsPath(o.ExePath) {
		return fmt.Errorf("executable path must be absolute, got %q", o.ExePath)
	}
	// Session 0 is the service session and has no desktop. Launching there is always a
	// mistake, and catching it here turns a silent black screen into a clear error.
	if o.SessionID == 0 {
		return errors.New("session 0 has no desktop; a helper launched there cannot capture")
	}
	return nil
}

// DesktopOrDefault returns the desktop to attach to.
func (o Options) DesktopOrDefault() string {
	if o.Desktop == "" {
		return DesktopDefault
	}
	return o.Desktop
}

// Window station and desktop names.
const (
	// DesktopDefault is the interactive desktop of a logged-on session — where the user's
	// applications live, and what a capture helper normally attaches to.
	DesktopDefault = `winsta0\default`

	// DesktopWinlogon is the secure desktop that owns the logon screen, the lock screen and
	// UAC prompts. Before anybody logs on, this is the only desktop in the console session
	// with anything drawn on it, so it is what must be captured to let a user log in
	// through the browser at all.
	//
	// Only SYSTEM may attach to it, which is why capturing it goes through LaunchAsSystem
	// rather than Launch: there is no user token to query yet.
	DesktopWinlogon = `winsta0\Winlogon`
)

// isAbsWindowsPath reports whether p is an absolute Windows path.
//
// Hand-rolled rather than filepath.IsAbs so the check keeps Windows semantics when this
// package is compiled on Linux for tests.
func isAbsWindowsPath(p string) bool {
	if len(p) >= 2 && p[0] == '\\' && p[1] == '\\' {
		return true // UNC
	}
	if len(p) >= 3 && isDriveLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func isDriveLetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// ErrPrivilegeNotHeld means the caller lacks SeTcbPrivilege.
//
// Distinguished from a generic failure because the remedy is specific and non-obvious: run
// as LocalSystem. An elevated Administrator shell does NOT have this privilege, so the same
// code that works as a service fails from an interactive admin prompt.
var ErrPrivilegeNotHeld = errors.New("SeTcbPrivilege is required to launch into another session; run as LocalSystem")

// ErrNoUserToken means the session has no user token to impersonate, which is the normal
// state for a session with nobody logged on.
var ErrNoUserToken = errors.New("no user token for that session; nobody is logged on")

// RestartDelay returns how long to wait before relaunching, given how many consecutive
// short-lived runs have occurred.
//
// Doubling from MinRestartInterval to MaxRestartInterval. Unlike the gateway reconnect
// schedule this has no jitter: there is exactly one agent per host, so there is no thundering
// herd to spread out, and a predictable delay is easier to reason about in a log.
func RestartDelay(consecutiveFailures int) time.Duration {
	if consecutiveFailures <= 0 {
		return MinRestartInterval
	}
	d := MinRestartInterval
	for i := 0; i < consecutiveFailures && d < MaxRestartInterval; i++ {
		d *= 2
	}
	if d > MaxRestartInterval {
		d = MaxRestartInterval
	}
	return d
}

// WasHealthy reports whether a run that lasted `ran` counts as healthy, and therefore
// whether the restart backoff should reset.
func WasHealthy(ran time.Duration) bool { return ran >= HealthyRuntime }
