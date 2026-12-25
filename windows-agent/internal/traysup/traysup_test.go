package traysup

import (
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/winsession"
)

func TestInteractiveWithUser(t *testing.T) {
	cases := []struct {
		name string
		s    winsession.Session
		want bool
	}{
		{"active console user", winsession.Session{ID: 1, User: "admin", State: winsession.StateActive}, true},
		{"connected rdp user", winsession.Session{ID: 2, User: "admin", State: winsession.StateConnected}, true},
		{"session 0 is the service", winsession.Session{ID: 0, User: "SYSTEM", State: winsession.StateActive}, false},
		{"no user signed in", winsession.Session{ID: 3, State: winsession.StateActive}, false},
		{"disconnected session", winsession.Session{ID: 4, User: "admin", State: winsession.StateDisconnected}, false},
	}
	for _, c := range cases {
		if got := interactiveWithUser(c.s); got != c.want {
			t.Errorf("%s: interactiveWithUser = %v, want %v", c.name, got, c.want)
		}
	}
}
