package interactive

import (
	"errors"
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/winsession"
)

func TestDecidePrefersLoggedInSession(t *testing.T) {
	p, err := Decide([]winsession.Session{
		{ID: 0, Name: "Services", State: winsession.StateDisconnected},
		{ID: 1, Name: "console", State: winsession.StateActive},
	}, 13)
	if err != nil {
		t.Fatal(err)
	}
	if p.SessionID != 13 || p.Desktop != DesktopDefault || !p.AsSystem || p.Disconnected {
		t.Fatalf("unexpected placement: %+v", p)
	}
}

func TestDecideActiveUserSession(t *testing.T) {
	sessions := []winsession.Session{
		{ID: 0, Name: "Services", State: winsession.StateDisconnected},
		{ID: 1, Name: "console", State: winsession.StateActive},
		{ID: 2, Name: "rdp-tcp#0", State: winsession.StateActive, User: "alice", IsRemote: true},
	}
	p, err := Decide(sessions, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.SessionID != 2 || p.Desktop != DesktopDefault || !p.AsSystem || p.Disconnected {
		t.Fatalf("unexpected placement: %+v", p)
	}
}

func TestDecideDisconnectedUserSession(t *testing.T) {
	sessions := []winsession.Session{
		{ID: 0, Name: "Services", State: winsession.StateDisconnected},
		{ID: 2, Name: "rdp-tcp#0", State: winsession.StateDisconnected, User: "alice", IsRemote: true},
	}
	p, err := Decide(sessions, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.SessionID != 2 || !p.Disconnected || p.Desktop != DesktopDefault || !p.AsSystem {
		t.Fatalf("unexpected placement: %+v", p)
	}
}

func TestDecidePreLogonConsole(t *testing.T) {
	sessions := []winsession.Session{
		{ID: 0, Name: "Services", State: winsession.StateDisconnected},
		{ID: 1, Name: "console", State: winsession.StateActive},
	}
	p, err := Decide(sessions, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.SessionID != 1 || p.Desktop != DesktopWinlogon || !p.AsSystem {
		t.Fatalf("unexpected placement: %+v", p)
	}
}

func TestDecideNoSession(t *testing.T) {
	_, err := Decide([]winsession.Session{{ID: 0, Name: "Services", State: winsession.StateDisconnected}}, 0)
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("err = %v, want ErrNoSession", err)
	}
}
