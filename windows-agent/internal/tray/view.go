// Package tray is the WarnHack status icon in the signed-in user's notification area.
//
// It runs as the user (never as SYSTEM), reads the service's state from internal/status, and
// shows it: a coloured icon with a tooltip and menu, a notification when a remote session
// starts or ends or files are moved, and a banner on screen for as long as somebody is
// viewing the desktop. It only displays; it cannot control the agent or end a session.
//
// This file decides WHAT to show from a status.Snapshot, so the wording and states are
// tested on any platform. The Win32 drawing lives in tray_windows.go.
package tray

import (
	"strings"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/status"
)

// IconState picks the icon colour.
type IconState int

const (
	// IconOffline: the service is not running or the agent is reconnecting.
	IconOffline IconState = iota
	// IconConnected: online and idle.
	IconConnected
	// IconAttention: the agent needs re-enrolment.
	IconAttention
	// IconViewing: somebody is viewing this desktop.
	IconViewing
)

// View is everything the tray shows for one state.
type View struct {
	Icon    IconState
	Tooltip string
	// Menu lines are informational and not clickable.
	Menu []string
	// Banner is shown on screen while non-empty.
	Banner string
	// Version is the agent version, for the About box.
	Version string
}

// version returns the agent version, or a placeholder when it is not known yet.
func (v View) version() string {
	if v.Version == "" {
		return "(unknown)"
	}
	return v.Version
}

// tooltipLimit is NOTIFYICONDATA.szTip's capacity minus the terminator.
const tooltipLimit = 127

// Build turns a snapshot into a View. snap is nil while the service cannot be reached.
func Build(snap *status.Snapshot, now time.Time) View {
	if snap == nil {
		return View{
			Icon:    IconOffline,
			Tooltip: "WarnHack Agent: the agent service is not running",
			Menu:    []string{"WarnHack Agent", "The agent service is not running"},
		}
	}

	v := View{Version: snap.Version, Menu: []string{"WarnHack Agent " + snap.Version}}
	var line string
	switch snap.Gateway {
	case status.GatewayConnected:
		v.Icon = IconConnected
		line = "Connected to WarnHack since " + clock(snap.GatewaySince, now)
		v.Tooltip = "WarnHack Agent: connected"
	case status.GatewayRejected:
		v.Icon = IconAttention
		line = "Not connected: this PC needs to be enrolled again"
		v.Tooltip = "WarnHack Agent: needs to be enrolled again"
	case status.GatewayReconnecting:
		v.Icon = IconOffline
		line = "Reconnecting to WarnHack…"
		v.Tooltip = "WarnHack Agent: reconnecting"
	default:
		v.Icon = IconOffline
		line = "Starting…"
		v.Tooltip = "WarnHack Agent: starting"
	}
	v.Menu = append(v.Menu, line)

	if len(snap.Sessions) > 0 {
		v.Icon = IconViewing
		names := viewers(snap.Sessions)
		v.Tooltip = "WarnHack: " + names + " can see and control this PC"
		for _, s := range snap.Sessions {
			v.Menu = append(v.Menu, "Remote session: "+label(s.Viewer)+" since "+clock(s.Since, now))
		}
		v.Banner = "Remote session · " + names + " can see and control this PC"
	}
	v.Tooltip = truncate(v.Tooltip, tooltipLimit)
	return v
}

// Notification is a toast.
type Notification struct {
	Title string
	Body  string
}

// SessionChanges returns the toasts for sessions that started or ended between two states.
func SessionChanges(prev, cur *status.Snapshot) []Notification {
	before := map[string]status.RemoteSession{}
	if prev != nil {
		for _, s := range prev.Sessions {
			before[s.ID] = s
		}
	}
	now := map[string]bool{}
	var out []Notification
	if cur != nil {
		for _, s := range cur.Sessions {
			now[s.ID] = true
			if _, ok := before[s.ID]; !ok {
				out = append(out, Notification{
					Title: "Remote session started",
					Body:  label(s.Viewer) + " can now see and control this PC through WarnHack.",
				})
			}
		}
	}
	// A lost connection to the service is not a session ending; only report an end the
	// service actually announced.
	if cur != nil {
		for id, s := range before {
			if !now[id] {
				out = append(out, Notification{
					Title: "Remote session ended",
					Body:  label(s.Viewer) + " is no longer connected to this PC.",
				})
			}
		}
	}
	return out
}

func viewers(sessions []status.RemoteSession) string {
	seen := map[string]bool{}
	var names []string
	for _, s := range sessions {
		n := label(s.Viewer)
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	return strings.Join(names, ", ")
}

func label(viewer string) string {
	if strings.TrimSpace(viewer) == "" {
		return "A WarnHack user"
	}
	return viewer
}

// clock shows a time of day, with the date when it was not today.
func clock(t, now time.Time) string {
	if t.IsZero() {
		return "now"
	}
	t, now = t.Local(), now.Local()
	if t.YearDay() == now.YearDay() && t.Year() == now.Year() {
		return t.Format("15:04")
	}
	return t.Format("2 Jan 15:04")
}

func truncate(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit-1]) + "…"
}
