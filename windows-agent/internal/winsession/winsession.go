// Package winsession finds the Windows session whose desktop can actually be captured.
//
// This exists because of a measured failure, not a theoretical one. A Windows service
// runs in session 0, which has no capturable desktop: a capture probe there fails with
// "The handle is invalid" while reporting a phantom 1024x768 screen. The same probe
// launched into the active user session captures full content. So the agent must run a
// helper in a user session, and must first work out which session that is.
//
// The obvious API for that, WTSGetActiveConsoleSessionId, is wrong. On Windows Server
// 2022 (build 20348) it returned session 1 — the physical console, connected but with no
// user logged on — while the desktop with real content was session 2, an RDP session.
// Targeting the console session would have captured a blank logon screen.
//
// The rule this package implements instead: enumerate every session, keep those in
// WTSActive state with a logged-on user, and prefer the one whose desktop is real.
package winsession

import (
	"errors"
	"fmt"
)

// State is a Windows session's connection state (WTS_CONNECTSTATE_CLASS).
type State uint32

const (
	StateActive State = iota
	StateConnected
	StateConnectQuery
	StateShadow
	StateDisconnected
	StateIdle
	StateListen
	StateReset
	StateDown
	StateInit
)

func (s State) String() string {
	switch s {
	case StateActive:
		return "Active"
	case StateConnected:
		return "Connected"
	case StateConnectQuery:
		return "ConnectQuery"
	case StateShadow:
		return "Shadow"
	case StateDisconnected:
		return "Disconnected"
	case StateIdle:
		return "Idle"
	case StateListen:
		return "Listen"
	case StateReset:
		return "Reset"
	case StateDown:
		return "Down"
	case StateInit:
		return "Init"
	default:
		return fmt.Sprintf("Unknown(%d)", uint32(s))
	}
}

// Session describes one Windows session.
type Session struct {
	ID       uint32
	Name     string // WinStation name, e.g. "console", "rdp-tcp#0", "services"
	State    State
	User     string // empty when no user is logged on
	Domain   string
	IsRemote bool // reached over RDP rather than the physical console
}

// String renders a session for logs. It deliberately includes the user name because
// attributing a capture session to a logged-on identity is an audit requirement.
func (s Session) String() string {
	user := s.User
	if user == "" {
		user = "(none)"
	}
	return fmt.Sprintf("id=%d name=%q state=%s user=%s remote=%t", s.ID, s.Name, s.State, user, s.IsRemote)
}

// Capturable reports whether this session is a plausible capture target.
//
// Two conditions, both learned from the probe:
//
//   - The session must be WTSActive. Session 1 of a cloud server can be WTSConnected with
//     no user and nothing rendered; capturing it would produce a logon screen.
//   - A user must be logged on. Session 0 always has no user, and an Active session
//     with no user is a logon desktop, not a working one.
func (s Session) Capturable() bool {
	return s.State == StateActive && s.User != "" && s.ID != 0
}

// ErrNoCapturableSession means no session currently has a desktop worth capturing.
//
// This is an expected condition, not a failure: on a server with nobody logged on there
// genuinely is no user desktop. The caller reports it upward rather than retrying
// blindly, because the resolution is a policy decision — wait, or fall back to a
// virtual display.
var ErrNoCapturableSession = errors.New("no active session with a logged-on user")

// Select picks the capture target from an enumerated session list.
//
// Preference order among capturable sessions:
//
//  1. Lowest session ID, which is the earliest-established interactive session.
//
// Console-versus-remote is deliberately NOT part of the ordering. The measured host had
// its only real desktop in an RDP session, so preferring the console would have picked
// the wrong one. Both are equally valid targets; what matters is that a user is on it.
func Select(sessions []Session) (Session, error) {
	var best Session
	found := false

	for _, s := range sessions {
		if !s.Capturable() {
			continue
		}
		if !found || s.ID < best.ID {
			best = s
			found = true
		}
	}
	if !found {
		return Session{}, ErrNoCapturableSession
	}
	return best, nil
}

// Describe renders every session for diagnostics.
//
// When Select returns ErrNoCapturableSession the operator needs to see what WAS there to
// understand why, so this is logged alongside the error rather than only on success.
func Describe(sessions []Session) string {
	if len(sessions) == 0 {
		return "(no sessions enumerated)"
	}
	out := ""
	for _, s := range sessions {
		mark := "  "
		if s.Capturable() {
			mark = "* "
		}
		out += mark + s.String() + "\n"
	}
	return out
}
