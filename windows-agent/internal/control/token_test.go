package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/enroll"
	"github.com/gorilla/websocket"
)

func jwtFor(name string, issued, expires time.Time) string {
	claims, _ := json.Marshal(map[string]any{"agentId": name, "iat": issued.Unix(), "exp": expires.Unix()})
	return "h." + base64.RawURLEncoding.EncodeToString(claims) + ".s"
}

// tokenGateway accepts only the tokens in valid, and exchanges tokens with rotate.
type tokenGateway struct {
	*httptest.Server
	mu       sync.Mutex
	valid    map[string]bool
	rotate   func(token string) (int, string)
	dials    int
	rotated  int
	keyProof string
	conns    []*websocket.Conn
}

func newTokenGateway(t *testing.T) *tokenGateway {
	g := &tokenGateway{valid: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc(Path, func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.dials++
		g.keyProof = r.Header.Get("X-Agent-Key-Proof")
		ok := g.valid[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		g.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		g.mu.Lock()
		g.conns = append(g.conns, conn)
		g.mu.Unlock()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/api/agent/rotate-token", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.rotated++
		status, token := g.rotate(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"success":%t,"token":%q}`, status == http.StatusOK, token)
	})
	g.Server = httptest.NewServer(mux)
	t.Cleanup(g.Close)
	return g
}

func (g *tokenGateway) counts() (dials, rotated, connected int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dials, g.rotated, len(g.conns)
}

type saved struct {
	mu     sync.Mutex
	tokens []string
}

func (s *saved) save(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = append(s.tokens, token)
	return nil
}

func (s *saved) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.tokens...)
}

func tokenClient(t *testing.T, g *tokenGateway, token string, s *saved, mutate func(*Config)) *Client {
	t.Helper()
	api, err := enroll.NewClient(g.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{GatewayURL: g.URL, AgentID: "a", AgentToken: token, SigningKey: testSigningKeyHex, Log: quietLogger(),
		RotateToken: api.RotateToken, SaveToken: s.save}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The reported fault: once the token from enrollment had expired, the first reconnect
// answered 401 and the agent stayed offline until somebody enrolled it again.
func TestExpiredTokenIsRenewedAndSaved(t *testing.T) {
	now := time.Now()
	old, fresh := jwtFor("old", now.Add(-20*time.Hour), now.Add(-12*time.Hour)), jwtFor("new", now, now.Add(8*time.Hour))
	g := newTokenGateway(t)
	g.valid[fresh] = true
	g.rotate = func(token string) (int, string) {
		if token != old {
			t.Errorf("exchanged %q", token)
		}
		return http.StatusOK, fresh
	}
	s := &saved{}
	rejected := false
	stop := runClient(t, tokenClient(t, g, old, s, func(c *Config) { c.OnRejected = func() { rejected = true } }))
	waitFor(t, "a connection with the new token", func() bool { _, _, n := g.counts(); return n == 1 })
	stop()

	if got := s.all(); len(got) != 1 || got[0] != fresh {
		t.Errorf("saved %v", got)
	}
	if rejected {
		t.Error("told the user to enroll again although the token was renewed")
	}
	if g.keyProof != "" {
		t.Error("sent X-Agent-Key-Proof without holding a key to sign with")
	}
}

func TestTokenIsRenewedAheadOfExpiryWhileConnected(t *testing.T) {
	now := time.Now()
	// Overdue in an 11-second life: renewed within the random 10% of that.
	first := jwtFor("1", now.Add(-10*time.Second), now.Add(time.Second))
	second := jwtFor("2", now, now.Add(8*time.Hour))
	g := newTokenGateway(t)
	g.valid[first], g.valid[second] = true, true
	g.rotate = func(string) (int, string) { return http.StatusOK, second }
	s := &saved{}
	stop := runClient(t, tokenClient(t, g, first, s, nil))
	waitFor(t, "the renewal", func() bool { return len(s.all()) == 1 })
	time.Sleep(200 * time.Millisecond)
	dials, rotated, _ := g.counts()
	stop()
	if dials != 1 {
		t.Errorf("%d connections, want the first to stay up", dials)
	}
	if rotated != 1 {
		t.Errorf("renewed %d times, want once", rotated)
	}
}

func TestEarlyRenewalBacksOffWhenTheBackendFails(t *testing.T) {
	defer func(d time.Duration) { renewRetryBase = d }(renewRetryBase)
	renewRetryBase = 100 * time.Millisecond
	now := time.Now()
	token := jwtFor("1", now.Add(-10*time.Second), now.Add(time.Second))
	g := newTokenGateway(t)
	g.valid[token] = true
	g.rotate = func(string) (int, string) { return http.StatusBadGateway, "" }
	s := &saved{}
	stop := runClient(t, tokenClient(t, g, token, s, nil))
	waitFor(t, "a first attempt", func() bool { _, n, _ := g.counts(); return n >= 1 })
	time.Sleep(time.Second) // 100, 200, 400 ms: at most four more
	dials, rotated, _ := g.counts()
	stop()
	if rotated < 2 || rotated > 5 {
		t.Errorf("%d attempts in a second, want 2 to 5", rotated)
	}
	if dials != 1 || len(s.all()) != 0 {
		t.Errorf("dials = %d, saved = %v: the connection must not suffer", dials, s.all())
	}
}

func TestRejectionHandling(t *testing.T) {
	g := newTokenGateway(t)
	s := &saved{}
	c := tokenClient(t, g, "bad", s, nil)
	usual := 7 * time.Second
	var st rejectionState

	// Backend restarting behind its proxy: nothing is known about the credentials.
	g.rotate = func(string) (int, string) { return http.StatusBadGateway, "" }
	if renewed, delay := c.handleRejection(context.Background(), &st, usual); renewed || delay != usual || st.refused != 0 {
		t.Errorf("502: renewed=%t delay=%v refused=%d", renewed, delay, st.refused)
	}

	// Refused: after ten in a row, ask rarely.
	g.rotate = func(string) (int, string) { return http.StatusUnauthorized, "" }
	for i := 1; i <= refusalsBeforeSlowRetry; i++ {
		_, delay := c.handleRejection(context.Background(), &st, usual)
		if slow := delay >= slowRetry; slow != (i == refusalsBeforeSlowRetry) {
			t.Errorf("refusal %d: delay %v", i, delay)
		}
	}

	// A gateway that hands out tokens and rejects them gets the growing backoff, not a loop.
	g.rotate = func(string) (int, string) { return http.StatusOK, "still-bad" }
	st = rejectionState{}
	if renewed, delay := c.handleRejection(context.Background(), &st, usual); !renewed || delay >= 2*time.Second {
		t.Errorf("first renewal: renewed=%t delay=%v", renewed, delay)
	}
	if renewed, delay := c.handleRejection(context.Background(), &st, usual); renewed || delay != usual {
		t.Errorf("second renewal in a row: renewed=%t delay=%v", renewed, delay)
	}
}

func TestARevokedAgentIsReportedAsRejected(t *testing.T) {
	g := newTokenGateway(t)
	g.rotate = func(string) (int, string) { return http.StatusUnauthorized, "" }
	var mu sync.Mutex
	var states []string
	note := func(s string) func() { return func() { mu.Lock(); states = append(states, s); mu.Unlock() } }
	stop := runClient(t, tokenClient(t, g, "revoked", &saved{}, func(c *Config) {
		c.OnRejected, c.OnReconnecting = note("rejected"), note("reconnecting")
	}))
	waitFor(t, "a report", func() bool { mu.Lock(); defer mu.Unlock(); return len(states) > 0 })
	stop()
	if states[0] != "rejected" {
		t.Errorf("states = %v: the tray must say that enrolling again is needed", states)
	}
}

func TestRenewalTime(t *testing.T) {
	now := time.Now()
	const life = 8 * time.Hour
	for _, tc := range []struct {
		name          string
		issued, since time.Time
		min, max      time.Duration
	}{
		{"fresh", now, time.Time{}, 6 * time.Hour, 6*time.Hour + 48*time.Minute},
		{"half used", now.Add(-4 * time.Hour), time.Time{}, 2 * time.Hour, 2*time.Hour + 48*time.Minute},
		{"overdue", now.Add(-7 * time.Hour), time.Time{}, 0, 48 * time.Minute},
		{"PC clock behind", now.Add(24 * time.Hour), time.Time{}, 6 * time.Hour, 6*time.Hour + 48*time.Minute},
		// A clock that is ahead makes a token we just got look expired: no renewal loop.
		{"PC clock ahead, token just received", now.Add(-24 * time.Hour), now, 6 * time.Hour, 6*time.Hour + 48*time.Minute},
	} {
		c := &Client{cfg: Config{AgentToken: jwtFor("a", tc.issued, tc.issued.Add(life))}, tokenSince: tc.since}
		for range 50 {
			got, ok := c.untilRenewal(now)
			// JWT times are whole seconds.
			if !ok || got < tc.min-time.Second || got > tc.max+time.Second {
				t.Errorf("%s: %v, %t, want %v to %v", tc.name, got, ok, tc.min, tc.max)
				break
			}
		}
	}
	for _, bad := range []string{"", "opaque", "a.!.c", jwtFor("a", now, now)} {
		if _, ok := (&Client{cfg: Config{AgentToken: bad}}).untilRenewal(now); ok {
			t.Errorf("%q has no lifetime to schedule by", bad)
		}
	}
}

func TestAFailedSaveKeepsTheNewTokenInUse(t *testing.T) {
	g := newTokenGateway(t)
	g.rotate = func(string) (int, string) { return http.StatusOK, "new" }
	c := tokenClient(t, g, "old", &saved{}, func(c *Config) {
		c.SaveToken = func(string) error { return errors.New("disk full") }
	})
	if err := c.renewToken(context.Background()); err != nil || c.cfg.AgentToken != "new" {
		t.Errorf("err = %v, token = %q", err, c.cfg.AgentToken)
	}
}
