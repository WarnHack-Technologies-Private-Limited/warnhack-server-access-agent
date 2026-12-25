package winsession

import (
	"errors"
	"strings"
	"testing"
)

// The exact session table measured on the EC2 Windows Server 2022 host. Every rule in
// this package exists because of what this table did to a naive implementation, so it is
// the primary fixture.
//
//	 SESSIONNAME   USERNAME        ID  STATE
//	>services                       0  Disc
//	 console                        1  Conn
//	 rdp-tcp#0     Administrator    2  Active
//	 31c5ce94...                65536  Listen
//	 rdp-tcp                    65537  Listen
func measuredHost() []Session {
	return []Session{
		{ID: 0, Name: "services", State: StateDisconnected, User: ""},
		{ID: 1, Name: "console", State: StateConnected, User: ""},
		{ID: 2, Name: "rdp-tcp#0", State: StateActive, User: "Administrator", Domain: "EC2AMAZ-EXAMPLE", IsRemote: true},
		{ID: 65536, Name: "31c5ce94259d4", State: StateListen, User: ""},
		{ID: 65537, Name: "rdp-tcp", State: StateListen, User: ""},
	}
}

// The regression test for the whole package. WTSGetActiveConsoleSessionId returned 1 on
// this host; session 1 was Connected with no user and rendered nothing. Selecting it
// would have captured a blank logon screen — which is what a textbook implementation
// does.
func TestSelectPicksTheSessionWithContentNotTheConsole(t *testing.T) {
	got, err := Select(measuredHost())
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if got.ID != 2 {
		t.Fatalf("selected session %d, want 2 — session 1 is the console and has no user, "+
			"which is exactly the WTSGetActiveConsoleSessionId trap", got.ID)
	}
	if got.User != "Administrator" {
		t.Errorf("User = %q, want Administrator", got.User)
	}
	if !got.IsRemote {
		t.Error("expected the selected session to be remote; the measured host's only real desktop was over RDP")
	}
}

func TestSession0IsNeverCapturable(t *testing.T) {
	// Even if session 0 somehow reported Active with a user, it must be rejected: a
	// process there cannot read a desktop at all.
	s := Session{ID: 0, Name: "services", State: StateActive, User: "SYSTEM"}
	if s.Capturable() {
		t.Error("session 0 reported capturable")
	}
}

func TestConnectedButUserlessSessionIsNotCapturable(t *testing.T) {
	// Session 1 on the measured host: Connected, no user, nothing rendered.
	s := Session{ID: 1, Name: "console", State: StateConnected, User: ""}
	if s.Capturable() {
		t.Error("a Connected session with no user reported capturable")
	}
}

func TestActiveWithoutUserIsNotCapturable(t *testing.T) {
	// An Active session with no logged-on user is a logon desktop. Capturing it would
	// stream the credential prompt, which is both useless and a privacy problem.
	s := Session{ID: 1, Name: "console", State: StateActive, User: ""}
	if s.Capturable() {
		t.Error("an Active session with no user reported capturable")
	}
}

func TestListenerPseudoSessionsAreNotCapturable(t *testing.T) {
	for _, s := range measuredHost() {
		if s.State == StateListen && s.Capturable() {
			t.Errorf("listener session %d reported capturable", s.ID)
		}
	}
}

func TestSelectPrefersLowestSessionID(t *testing.T) {
	// Two users logged on: take the earliest-established interactive session, so the
	// choice is deterministic rather than dependent on enumeration order.
	sessions := []Session{
		{ID: 5, Name: "rdp-tcp#2", State: StateActive, User: "bob"},
		{ID: 2, Name: "rdp-tcp#0", State: StateActive, User: "alice"},
		{ID: 7, Name: "rdp-tcp#3", State: StateActive, User: "carol"},
	}
	got, err := Select(sessions)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if got.ID != 2 || got.User != "alice" {
		t.Errorf("selected %s, want session 2 (alice)", got)
	}
}

// Console-versus-remote must not affect the choice. The measured host proved that
// preferring the console picks a blank desktop.
func TestSelectDoesNotPreferConsoleOverRemote(t *testing.T) {
	sessions := []Session{
		{ID: 3, Name: "rdp-tcp#0", State: StateActive, User: "alice", IsRemote: true},
		{ID: 9, Name: "console", State: StateActive, User: "bob", IsRemote: false},
	}
	got, err := Select(sessions)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if got.ID != 3 {
		t.Errorf("selected session %d, want 3 — remoteness must not outrank session order", got.ID)
	}
}

// The agent has to work with nobody signed in. This is what the
// session table looks like then, and it must produce a distinguishable error rather than
// a zero-value session a caller might use.
func TestNoLoggedOnUserYieldsErrNoCapturableSession(t *testing.T) {
	sessions := []Session{
		{ID: 0, Name: "services", State: StateDisconnected},
		{ID: 1, Name: "console", State: StateConnected},
		{ID: 65537, Name: "rdp-tcp", State: StateListen},
	}
	got, err := Select(sessions)
	if !errors.Is(err, ErrNoCapturableSession) {
		t.Fatalf("error = %v, want ErrNoCapturableSession", err)
	}
	if got.ID != 0 || got.User != "" {
		t.Errorf("expected a zero Session on failure, got %s", got)
	}
}

func TestSelectOnEmptyList(t *testing.T) {
	if _, err := Select(nil); !errors.Is(err, ErrNoCapturableSession) {
		t.Errorf("error = %v, want ErrNoCapturableSession", err)
	}
}

// A disconnected RDP session still has a desktop in memory, but no one is watching it and
// Windows may stop compositing. Treat it as not capturable and let the caller decide.
func TestDisconnectedSessionIsNotCapturable(t *testing.T) {
	s := Session{ID: 2, Name: "rdp-tcp#0", State: StateDisconnected, User: "Administrator"}
	if s.Capturable() {
		t.Error("a Disconnected session reported capturable")
	}
}

func TestStateStrings(t *testing.T) {
	// These appear in operator-facing diagnostics, so they must be readable and stable.
	cases := map[State]string{
		StateActive: "Active", StateConnected: "Connected", StateDisconnected: "Disconnected",
		StateListen: "Listen", StateIdle: "Idle", StateDown: "Down",
	}
	for s, want := range cases {
		if got := s.String(); got != want {
			t.Errorf("State(%d).String() = %q, want %q", uint32(s), got, want)
		}
	}
	if got := State(99).String(); got != "Unknown(99)" {
		t.Errorf("State(99).String() = %q", got)
	}
}

func TestDescribeMarksCapturableSessions(t *testing.T) {
	// When Select fails the operator needs to see what was there. The marker is how they
	// spot that nothing qualified.
	out := Describe(measuredHost())
	if !strings.Contains(out, "* id=2") {
		t.Errorf("session 2 not marked capturable:\n%s", out)
	}
	if strings.Contains(out, "* id=1") || strings.Contains(out, "* id=0") {
		t.Errorf("a non-capturable session was marked:\n%s", out)
	}
	if !strings.Contains(out, "user=(none)") {
		t.Errorf("userless sessions should render explicitly:\n%s", out)
	}
}

func TestDescribeEmpty(t *testing.T) {
	if got := Describe(nil); got == "" {
		t.Error("Describe(nil) should say something rather than return empty")
	}
}
