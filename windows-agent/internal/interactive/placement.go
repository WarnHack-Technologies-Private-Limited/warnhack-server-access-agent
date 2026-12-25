// Package interactive decides where the capture helper runs and repairs the target
// session before capture starts.
//
// It is the plan the agent follows for the session the desktop lives in, distinct from
// the capture stack itself. The rules come from measured behaviour
// (see internal/winsession and its notes): the console session API lies, a
// disconnected session has no display surface, and the pre-logon desktop is the secure
// Winlogon desktop that only SYSTEM may attach to.
package interactive

import (
	"errors"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/winsession"
)

// Desktop names a window station and desktop to attach a helper to.
const (
	// DesktopDefault is the interactive desktop of a logged-on session.
	DesktopDefault = `winsta0\default`

	// DesktopWinlogon is the secure desktop that owns the logon and lock screens.
	// Before anybody logs on it is the only desktop with anything drawn on it, and
	// only SYSTEM may attach to it.
	DesktopWinlogon = `winsta0\Winlogon`
)

// Placement is where the capture helper must run.
type Placement struct {
	SessionID uint32
	Desktop   string
	// AsSystem selects helper.LaunchAsSystem over helper.Launch: a SYSTEM token
	// retargeted into the session, rather than the logged-on user's token.
	//
	// Set for every placement. The pre-logon console has no user token at all. A logged-on
	// session has one, but under UAC it is the filtered, medium-integrity token, and User
	// Interface Privilege Isolation silently discards SendInput aimed at any higher-integrity
	// window — an Administrator PowerShell, Task Manager, an installer, regedit. SendInput
	// still reports success, so the symptom is "keystrokes and clicks do nothing" with no
	// error anywhere. Injecting from SYSTEM is how every Windows remote-access product
	// reaches those windows. The helper creates no windows (CREATE_NO_WINDOW), so running it
	// on the user's desktop as SYSTEM exposes no UI surface to that user.
	AsSystem bool
	// Disconnected means the chosen session is in WTSDisconnected state and must be
	// repaired with tscon before capture, or it will have no display surface.
	Disconnected bool
}

// ErrNoSession means there is no session to capture at all — not even a console
// session to serve the logon screen from.
var ErrNoSession = errors.New("no Windows session to capture")

// Decide picks the target session and desktop.
//
// Preference order:
//
//  1. A session created by an interactive logon (credential): its id comes from the
//     logon token, and its desktop is the user's default desktop.
//  2. An Active session with a logged-on user (winsession.Select).
//  3. A Disconnected session with a logged-on user, repairable via tscon.
//  4. The console session with nobody logged on: capture the Winlogon desktop so the
//     user can reach the logon screen through the browser.
func Decide(sessions []winsession.Session, loggedInSessionID uint32) (Placement, error) {
	if loggedInSessionID != 0 {
		return Placement{SessionID: loggedInSessionID, Desktop: DesktopDefault, AsSystem: true}, nil
	}

	if s, err := winsession.Select(sessions); err == nil {
		return Placement{SessionID: s.ID, Desktop: DesktopDefault, AsSystem: true}, nil
	}

	// A disconnected session still has a logged-on user; tscon reattaches its display.
	// It is not Capturable(), so winsession.Select skipped it — that is the point of
	// this branch rather than an omission.
	for _, s := range sessions {
		if s.ID != 0 && s.User != "" && s.State == winsession.StateDisconnected {
			return Placement{SessionID: s.ID, Desktop: DesktopDefault, AsSystem: true, Disconnected: true}, nil
		}
	}

	// Pre-logon: the console session (lowest non-zero id) on the secure desktop.
	var console uint32
	for _, s := range sessions {
		if s.ID == 0 {
			continue
		}
		if console == 0 || s.ID < console {
			console = s.ID
		}
	}
	if console == 0 {
		return Placement{}, ErrNoSession
	}
	return Placement{SessionID: console, Desktop: DesktopWinlogon, AsSystem: true}, nil
}
