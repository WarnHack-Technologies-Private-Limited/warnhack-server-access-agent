package tray

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/status"
)

var now = time.Date(2026, 10, 25, 15, 30, 0, 0, time.Local)

func TestWithoutTheServiceTheTraySaysSo(t *testing.T) {
	v := Build(nil, now)
	if v.Icon != IconOffline || !strings.Contains(v.Tooltip, "not running") || v.Banner != "" {
		t.Errorf("view = %+v", v)
	}
}

func TestConnectedShowsSince(t *testing.T) {
	v := Build(&status.Snapshot{Version: "4.30.0", Gateway: status.GatewayConnected,
		GatewaySince: now.Add(-time.Hour)}, now)
	if v.Icon != IconConnected || v.Banner != "" {
		t.Errorf("view = %+v", v)
	}
	if v.Menu[0] != "WarnHack Agent 4.30.0" || v.Menu[1] != "Connected to WarnHack since 14:30" {
		t.Errorf("menu = %q", v.Menu)
	}
}

func TestStatesMapToIcons(t *testing.T) {
	cases := map[status.GatewayState]IconState{
		status.GatewayStarting:     IconOffline,
		status.GatewayReconnecting: IconOffline,
		status.GatewayRejected:     IconAttention,
		status.GatewayConnected:    IconConnected,
	}
	for gw, want := range cases {
		if got := Build(&status.Snapshot{Gateway: gw}, now).Icon; got != want {
			t.Errorf("%s: icon %d, want %d", gw, got, want)
		}
	}
}

// While anybody is viewing, the icon, tooltip, menu and banner all say who — whatever the
// connection state.
func TestAViewerIsShownEverywhere(t *testing.T) {
	v := Build(&status.Snapshot{Gateway: status.GatewayConnected, Sessions: []status.RemoteSession{
		{ID: "a", Viewer: "Alex Example (alex@example.com)", Since: now.Add(-5 * time.Minute)},
	}}, now)
	if v.Icon != IconViewing {
		t.Errorf("icon = %d", v.Icon)
	}
	for _, s := range []string{v.Tooltip, v.Banner, v.Menu[2]} {
		if !strings.Contains(s, "Alex Example") {
			t.Errorf("%q does not name the viewer", s)
		}
	}
	if !strings.Contains(v.Menu[2], "since 15:25") {
		t.Errorf("menu line = %q", v.Menu[2])
	}
}

func TestAnUnnamedViewerIsStillAnnounced(t *testing.T) {
	v := Build(&status.Snapshot{Sessions: []status.RemoteSession{{ID: "a"}}}, now)
	if !strings.Contains(v.Banner, "A WarnHack user") {
		t.Errorf("banner = %q", v.Banner)
	}
}

func TestTooltipFitsTheNotifyIconLimit(t *testing.T) {
	long := strings.Repeat("Very Long Name ", 20)
	v := Build(&status.Snapshot{Sessions: []status.RemoteSession{{ID: "a", Viewer: long}}}, now)
	if n := utf8.RuneCountInString(v.Tooltip); n > tooltipLimit {
		t.Errorf("tooltip is %d characters, limit %d", n, tooltipLimit)
	}
}

func TestSessionChangesAnnounceStartsAndEnds(t *testing.T) {
	a := status.RemoteSession{ID: "a", Viewer: "Alex"}
	b := status.RemoteSession{ID: "b", Viewer: "Priya"}
	prev := &status.Snapshot{Sessions: []status.RemoteSession{a}}
	cur := &status.Snapshot{Sessions: []status.RemoteSession{b}}

	got := SessionChanges(prev, cur)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Title != "Remote session started" || !strings.Contains(got[0].Body, "Priya") {
		t.Errorf("start = %+v", got[0])
	}
	if got[1].Title != "Remote session ended" || !strings.Contains(got[1].Body, "Alex") {
		t.Errorf("end = %+v", got[1])
	}
}

// Losing the pipe is not the end of a session: the tray must not claim a viewer left when it
// simply stopped hearing from the service.
func TestLosingTheServiceDoesNotAnnounceAnEnd(t *testing.T) {
	prev := &status.Snapshot{Sessions: []status.RemoteSession{{ID: "a", Viewer: "Alex"}}}
	if got := SessionChanges(prev, nil); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestATrayStartedMidSessionAnnouncesIt(t *testing.T) {
	cur := &status.Snapshot{Sessions: []status.RemoteSession{{ID: "a", Viewer: "Alex"}}}
	if got := SessionChanges(nil, cur); len(got) != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestIconPixels(t *testing.T) {
	for _, size := range []int{16, 20, 24, 32} {
		px := IconPixels(IconConnected, size)
		if len(px) != size*size*4 {
			t.Fatalf("size %d: %d bytes", size, len(px))
		}
		// Corners are outside the circle: transparent.
		if px[3] != 0 {
			t.Errorf("size %d: corner alpha %d, want 0", size, px[3])
		}
		// Centre-left of the circle is solid state colour (BGRA of 0x2E7D32).
		i := ((size/2)*size + size/8) * 4
		if px[i+3] != 255 || px[i+2] != 0x2E || px[i+1] != 0x7D || px[i] != 0x32 {
			t.Errorf("size %d: left edge pixel = %v", size, px[i:i+4])
		}
	}
	// The glyph is white: the top edge of the screen outline at the centre column.
	px := IconPixels(IconViewing, 32)
	i := ((9)*32 + 16) * 4
	if px[i] < 200 || px[i+1] < 200 || px[i+2] < 200 {
		t.Errorf("glyph pixel = %v, want near white", px[i:i+4])
	}
}
