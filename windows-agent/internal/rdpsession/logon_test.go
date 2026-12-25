package rdpsession

import "testing"

func TestSplitUsername(t *testing.T) {
	cases := []struct {
		in, user, domain string
	}{
		{`DOMAIN\alice`, "alice", "DOMAIN"},
		{"alice@example.com", "alice", "example.com"},
		{"admin@corp.example.com", "admin", "corp.example.com"},
		{"alice", "alice", ""},
		{"  CONTOSO\\bob  ", "bob", "CONTOSO"},
		{"@local", "@local", ""},
	}
	for _, c := range cases {
		u, d := splitUsername(c.in)
		if u != c.user || d != c.domain {
			t.Errorf("splitUsername(%q) = (%q, %q), want (%q, %q)", c.in, u, d, c.user, c.domain)
		}
	}
}
