package status

import (
	"strings"
	"testing"
	"time"
)

// next waits for the subscription to wake and returns what it drained.
func next(t *testing.T, sub *Subscription) []Message {
	t.Helper()
	select {
	case <-sub.Wake():
		return sub.Drain()
	case <-time.After(2 * time.Second):
		t.Fatal("no message")
		return nil
	}
}

func TestSubscribeStartsWithTheCurrentState(t *testing.T) {
	h := NewHub("4.30.0", 0)
	h.SetGateway(GatewayConnected)
	msgs := next(t, h.Subscribe(1))
	if len(msgs) != 1 || msgs[0].Kind != "state" {
		t.Fatalf("got %+v", msgs)
	}
	s := msgs[0].State
	if s.Version != "4.30.0" || s.Gateway != GatewayConnected || s.Sessions == nil {
		t.Errorf("snapshot = %+v", s)
	}
}

func TestRepeatingAGatewayStateKeepsItsStartTime(t *testing.T) {
	h := NewHub("v", 0)
	clock := time.Date(2026, 10, 25, 14, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return clock }
	h.SetGateway(GatewayConnected)
	clock = clock.Add(time.Hour)
	h.SetGateway(GatewayConnected)
	if got := h.Snapshot(1).GatewaySince; !got.Equal(clock.Add(-time.Hour)) {
		t.Errorf("connected since %v, want the first transition", got)
	}
}

// A tray hears only about its own desktop: on a shared host one user must not learn who is
// viewing another user's session.
func TestSessionsAreVisibleOnlyToTheirOwnWindowsSession(t *testing.T) {
	h := NewHub("v", 0)
	mine, theirs := h.Subscribe(2), h.Subscribe(3)
	mine.Drain()
	theirs.Drain()

	h.SessionStarted(RemoteSession{ID: "s1", Viewer: "Alex", WinSession: 2})
	got := next(t, mine)
	if len(got) != 1 || len(got[0].State.Sessions) != 1 || got[0].State.Sessions[0].Viewer != "Alex" {
		t.Fatalf("own tray got %+v", got)
	}
	other := next(t, theirs) // it is told the state changed, but sees no session
	if len(other[0].State.Sessions) != 0 {
		t.Errorf("another session's tray saw %+v", other[0].State.Sessions)
	}

	h.SessionEnded("s1")
	if s := next(t, mine)[0].State.Sessions; len(s) != 0 {
		t.Errorf("session still listed after it ended: %+v", s)
	}
}

func TestOnlyTheNewestStateIsDelivered(t *testing.T) {
	h := NewHub("v", 0)
	sub := h.Subscribe(1)
	h.SetGateway(GatewayConnected)
	h.SetGateway(GatewayReconnecting)
	msgs := next(t, sub)
	if len(msgs) != 1 || msgs[0].State.Gateway != GatewayReconnecting {
		t.Errorf("got %+v, want only the newest state", msgs)
	}
}

func TestFileActivityIsGroupedIntoOneNotice(t *testing.T) {
	h := NewHub("v", 20*time.Millisecond)
	sub := h.Subscribe(1)
	sub.Drain()

	for _, f := range []string{"a.txt", "b.txt", "c.txt"} {
		h.FileActivity(1, "Alex Example", FileUpload, f)
	}
	msgs := next(t, sub)
	if len(msgs) != 1 || msgs[0].Kind != "notice" {
		t.Fatalf("got %+v, want one notice", msgs)
	}
	if !strings.Contains(msgs[0].Notice.Body, "Alex Example copied 3 files to this PC") {
		t.Errorf("body = %q", msgs[0].Notice.Body)
	}
}

func TestASingleFileIsNamed(t *testing.T) {
	h := NewHub("v", 10*time.Millisecond)
	sub := h.Subscribe(1)
	sub.Drain()
	h.FileActivity(1, "", FileDownload, "report.pdf")
	n := next(t, sub)[0].Notice
	if n.Body != "A WarnHack user copied report.pdf from this PC." {
		t.Errorf("body = %q", n.Body)
	}
}

func TestFileActivityStaysOnItsWindowsSession(t *testing.T) {
	h := NewHub("v", 10*time.Millisecond)
	mine, theirs := h.Subscribe(1), h.Subscribe(2)
	mine.Drain()
	theirs.Drain()
	h.FileActivity(1, "Alex", FileDelete, "secret.docx")
	next(t, mine)
	select {
	case <-theirs.Wake():
		t.Errorf("another session's tray was told: %+v", theirs.Drain())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestUninterestingFileActionsAreIgnored(t *testing.T) {
	h := NewHub("v", 10*time.Millisecond)
	sub := h.Subscribe(1)
	sub.Drain()
	h.FileActivity(1, "Alex", "list", "/")
	select {
	case <-sub.Wake():
		t.Errorf("got %+v for a listing", sub.Drain())
	case <-time.After(60 * time.Millisecond):
	}
}

func TestNoticesQueueUpToALimit(t *testing.T) {
	sub := &Subscription{wake: make(chan struct{}, 1)}
	for i := 0; i < subQueueLimit+5; i++ {
		sub.pushNotice(Notice{Body: string(rune('a' + i%26))})
	}
	if got := len(sub.Drain()); got != subQueueLimit {
		t.Errorf("drained %d notices, want %d", got, subQueueLimit)
	}
}
