package tunnel

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/gorilla/websocket"
)

func tokenUntil(t time.Time, name string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte("{}")) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d,"n":%q}`, t.Unix(), name))) + ".x"
}

// A connection that lasts longer than two tokens used to end up with an expired
// one, because the token was renewed once and never again.
func TestTokenIsRenewedForAsLongAsTheConnectionLasts(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := asked.Add(1)
		if n == 2 || n == 3 { // the gateway restarts
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, `{"success":true,"token":%q}`, tokenUntil(time.Now().Add(8*time.Hour), fmt.Sprint(n)))
	}))
	defer srv.Close()
	cfg := &config.Config{GatewayURL: srv.URL, AgentID: "a", AgentToken: tokenUntil(time.Now().Add(time.Hour), "0"), ConfigPath: filepath.Join(t.TempDir(), "c")}
	c := NewConnector(cfg, &chattyHandler{}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.renewTokens(ctx, func(token string, now time.Time) (time.Duration, error) {
			if _, err := renewalWait(token, now); err != nil {
				return 0, err
			}
			return 5 * time.Millisecond, nil
		}, 5*time.Millisecond)
		close(done)
	}()
	for end := time.Now().Add(5 * time.Second); asked.Load() < 6; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("asked %d times", asked.Load())
		}
	}
	cancel()
	<-done
	if cfg.AgentToken == tokenUntil(time.Now().Add(time.Hour), "0") {
		t.Fatal("still the first token")
	}
}

func TestRenewalWait(t *testing.T) {
	now := time.Now()
	for left, want := range map[time.Duration]time.Duration{
		8 * time.Hour:    6 * time.Hour,
		10 * time.Second: minRenewalWait,
		-3 * time.Hour:   expiredRenewalWait, // the clock here is ahead: do not renew without end
	} {
		got, err := renewalWait(tokenUntil(now.Add(left), "x"), now)
		if err != nil || got < want-2*time.Second || got > want+2*time.Second {
			t.Errorf("%v left: %v %v, want %v", left, got, err, want)
		}
	}
	if _, err := renewalWait("not a token", now); err == nil {
		t.Error("an unreadable token has no wait")
	}
}

func TestBackoffIsQuickAtFirstAndBounded(t *testing.T) {
	var fiveSeconds, tries time.Duration
	for i := 1; fiveSeconds < 5*time.Second; i++ {
		fiveSeconds += retryAfter[i-1]
		tries++
	}
	if fiveSeconds > 7*time.Second || tries > 6 {
		t.Errorf("a gateway that is away for 5s is found after %v and %d tries", fiveSeconds, tries)
	}
	for attempt := -1; attempt < 200; attempt++ {
		for i := 0; i < 50; i++ {
			d := backoff(attempt)
			if d < 200*time.Millisecond || d > 75*time.Second {
				t.Fatalf("attempt %d waits %v", attempt, d)
			}
			if attempt > 20 && d < 45*time.Second {
				t.Fatalf("attempt %d waits only %v", attempt, d)
			}
		}
	}
}

// The gateway only sees that an agent was gone. The agent knows why.
func TestTellsTheGatewayAboutTheOutage(t *testing.T) {
	saved := retryAfter
	retryAfter = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	defer func() { retryAfter = saved }()

	var dials atomic.Int32
	told := make(chan string, 10)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := dials.Add(1)
		if n == 2 || n == 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		told <- r.Header.Get("X-Agent-Last-Outage")
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		if n == 1 || n == 4 {
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1001, "restarting"), time.Now().Add(time.Second))
			conn.Close()
			return
		}
		defer conn.Close()
		_, _, _ = conn.ReadMessage()
	}))
	defer srv.Close()

	c := NewConnector(&config.Config{GatewayURL: srv.URL, AgentID: "a", AgentToken: tokenUntil(time.Now().Add(time.Hour), "0"), MetricsIntervalSec: 60}, &chattyHandler{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	next := func() string {
		select {
		case s := <-told:
			return s
		case <-time.After(5 * time.Second):
			t.Fatal("no connection")
			return ""
		}
	}
	if s := next(); s != "" {
		t.Errorf("the first connection has no outage to tell: %q", s)
	}
	if s := next(); s != "seconds=0 cause=closed-1001 tries=2 last=http-502" {
		t.Errorf("told %q", s)
	}
	if s := next(); s != "seconds=0 cause=closed-1001 tries=0" {
		t.Errorf("the outage before was told again: %q", s)
	}
	cancel()
	<-done
}

func TestDialErrorNamesTheStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer srv.Close()
	c := NewConnector(&config.Config{GatewayURL: srv.URL, AgentID: "a"}, &chattyHandler{}, nil)
	if err := c.connectAndServe(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("got %v", err)
	}
}

func TestWatchdog(t *testing.T) {
	var gaveUp atomic.Int32
	saved := giveUp
	giveUp = func() { gaveUp.Add(1) }
	defer func() { giveUp = saved }()

	c := NewConnector(&config.Config{AgentID: "a"}, &chattyHandler{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.aliveFor(20 * time.Millisecond)
	done := make(chan struct{})
	go func() { c.watch(ctx, 5*time.Millisecond, 100*time.Millisecond); close(done) }()
	for i := 0; i < 20; i++ { // much longer than the grace, but it keeps showing up
		time.Sleep(20 * time.Millisecond)
		c.aliveFor(20 * time.Millisecond)
	}
	if gaveUp.Load() != 0 {
		t.Fatal("gave up a connection that is alive")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("did not notice that it hangs")
	}
	if gaveUp.Load() != 1 {
		t.Fatalf("gave up %d times", gaveUp.Load())
	}
}
