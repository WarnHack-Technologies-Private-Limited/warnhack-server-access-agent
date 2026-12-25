// Package status tells the person at the PC what the agent is doing.
//
// The service runs as SYSTEM in session 0 and cannot draw anything, so a small tray program
// runs in each signed-in user's session (internal/tray) and shows the agent's state: whether
// it is connected, and — above all — when somebody is viewing and controlling the desktop or
// moving files. This package is the service side of that: a Hub that collects the state from
// the control connection, the desktop sessions and the file manager, and a local pipe that
// streams it to the trays as JSON lines.
//
// The stream is one-way, service to tray. The tray cannot ask the service to do anything,
// which is a deliberate product decision (the local user is informed, not given control over
// remote sessions) and keeps the pipe from being an attack surface.
//
// Privacy between users: a tray only hears about remote sessions and file activity on its
// own Windows session, so on a multi-user host one user never learns another's file names
// or who is viewing their desktop.
package status

import (
	"sort"
	"strconv"
	"sync"
	"time"
)

// GatewayState is the control connection's condition.
type GatewayState string

const (
	// GatewayStarting is the state before the first connection attempt finishes.
	GatewayStarting GatewayState = "starting"
	// GatewayConnected means the agent is online and reachable from WarnHack.
	GatewayConnected GatewayState = "connected"
	// GatewayReconnecting means the connection dropped and the agent is retrying.
	GatewayReconnecting GatewayState = "reconnecting"
	// GatewayRejected means the gateway refused the agent's credential: it needs re-enrolment.
	GatewayRejected GatewayState = "rejected"
)

// RemoteSession is one remote desktop session.
type RemoteSession struct {
	ID string `json:"id"`
	// Viewer names the WarnHack user, e.g. "Alex Example (alex@example.com)".
	Viewer string    `json:"viewer"`
	Since  time.Time `json:"since"`
	// WinSession is the Windows session being shown, which decides which tray hears of it.
	WinSession uint32 `json:"winSession"`
}

// Snapshot is the state one tray is shown.
type Snapshot struct {
	Version      string          `json:"version"`
	Gateway      GatewayState    `json:"gateway"`
	GatewaySince time.Time       `json:"gatewaySince"`
	Sessions     []RemoteSession `json:"sessions"`
}

// Notice is a one-off notification, such as files arriving.
type Notice struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// Message is one line on the pipe.
type Message struct {
	Kind   string    `json:"kind"` // "state" or "notice"
	State  *Snapshot `json:"state,omitempty"`
	Notice *Notice   `json:"notice,omitempty"`
}

// File actions worth telling the user about. Listing, renaming and creating folders are not:
// they change nothing a person would miss.
const (
	FileUpload   = "upload"
	FileDownload = "download"
	FileDelete   = "delete"
)

// DefaultNoticeQuiet is how long file activity must pause before its notice goes out. A drop
// of two thousand files becomes one "copied 2000 files" rather than two thousand toasts.
const DefaultNoticeQuiet = 2 * time.Second

// maxNoticeDelay caps how long activity is held back: a transfer that never pauses still
// reports itself.
const maxNoticeDelay = 15 * time.Second

// subQueueLimit bounds queued notices per tray. A tray that stops reading loses the oldest;
// states never queue (only the newest matters).
const subQueueLimit = 20

// Hub holds the agent's state and fans it out to subscribers.
type Hub struct {
	quiet time.Duration

	mu       sync.Mutex
	version  string
	gateway  GatewayState
	since    time.Time
	sessions map[string]RemoteSession
	subs     map[*Subscription]struct{}
	pending  map[activityKey]*activity
	now      func() time.Time
}

// NewHub builds a Hub. quiet <= 0 uses DefaultNoticeQuiet.
func NewHub(version string, quiet time.Duration) *Hub {
	if quiet <= 0 {
		quiet = DefaultNoticeQuiet
	}
	h := &Hub{
		quiet:    quiet,
		version:  version,
		gateway:  GatewayStarting,
		sessions: map[string]RemoteSession{},
		subs:     map[*Subscription]struct{}{},
		pending:  map[activityKey]*activity{},
		now:      time.Now,
	}
	h.since = h.now()
	return h
}

// SetGateway records the control connection's state. Repeating the current state is a no-op,
// so "connected since" stays the time the connection actually came up.
func (h *Hub) SetGateway(s GatewayState) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s == h.gateway {
		return
	}
	h.gateway = s
	h.since = h.now()
	h.broadcastLocked()
}

// SessionStarted records a remote desktop session.
func (h *Hub) SessionStarted(s RemoteSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.Since.IsZero() {
		s.Since = h.now()
	}
	h.sessions[s.ID] = s
	h.broadcastLocked()
}

// SessionEnded removes a remote desktop session.
func (h *Hub) SessionEnded(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.sessions[id]; !ok {
		return
	}
	delete(h.sessions, id)
	h.broadcastLocked()
}

// FileActivity records a file transfer or deletion on a Windows session's behalf. Activity is
// grouped by who did it and what they did, and announced once it pauses.
func (h *Hub) FileActivity(winSession uint32, who, action, name string) {
	switch action {
	case FileUpload, FileDownload, FileDelete:
	default:
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	key := activityKey{winSession: winSession, who: who, action: action}
	a := h.pending[key]
	if a == nil {
		a = &activity{first: h.now()}
		h.pending[key] = a
	}
	a.count++
	a.last = name
	if a.timer != nil {
		a.timer.Stop()
	}
	wait := h.quiet
	if held := h.now().Sub(a.first); held+wait > maxNoticeDelay {
		wait = max(0, maxNoticeDelay-held)
	}
	a.timer = time.AfterFunc(wait, func() { h.flush(key, a) })
}

func (h *Hub) flush(key activityKey, a *activity) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending[key] != a {
		return // superseded
	}
	delete(h.pending, key)
	n := describeActivity(key.who, key.action, a.count, a.last)
	for sub := range h.subs {
		if sub.winSession == key.winSession {
			sub.pushNotice(n)
		}
	}
}

// Subscribe starts a stream for the tray in winSession. The first message is the current
// state.
func (h *Hub) Subscribe(winSession uint32) *Subscription {
	h.mu.Lock()
	defer h.mu.Unlock()
	sub := &Subscription{winSession: winSession, wake: make(chan struct{}, 1)}
	h.subs[sub] = struct{}{}
	sub.pushState(h.snapshotLocked(winSession))
	return sub
}

// Unsubscribe ends a stream.
func (h *Hub) Unsubscribe(sub *Subscription) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs, sub)
}

// Snapshot returns the state as winSession's tray sees it.
func (h *Hub) Snapshot(winSession uint32) Snapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.snapshotLocked(winSession)
}

func (h *Hub) snapshotLocked(winSession uint32) Snapshot {
	s := Snapshot{Version: h.version, Gateway: h.gateway, GatewaySince: h.since, Sessions: []RemoteSession{}}
	for _, rs := range h.sessions {
		if rs.WinSession == winSession {
			s.Sessions = append(s.Sessions, rs)
		}
	}
	sort.Slice(s.Sessions, func(i, j int) bool {
		if !s.Sessions[i].Since.Equal(s.Sessions[j].Since) {
			return s.Sessions[i].Since.Before(s.Sessions[j].Since)
		}
		return s.Sessions[i].ID < s.Sessions[j].ID
	})
	return s
}

func (h *Hub) broadcastLocked() {
	for sub := range h.subs {
		sub.pushState(h.snapshotLocked(sub.winSession))
	}
}

type activityKey struct {
	winSession uint32
	who        string
	action     string
}

type activity struct {
	first time.Time
	count int
	last  string
	timer *time.Timer
}

func describeActivity(who, action string, count int, last string) Notice {
	if who == "" {
		who = "A WarnHack user"
	}
	what := last
	if count > 1 {
		what = strconv.Itoa(count) + " files"
	}
	switch action {
	case FileUpload:
		return Notice{Title: "Files copied to this PC", Body: who + " copied " + what + " to this PC."}
	case FileDownload:
		return Notice{Title: "Files copied from this PC", Body: who + " copied " + what + " from this PC."}
	default:
		if count > 1 {
			what = strconv.Itoa(count) + " items"
		}
		return Notice{Title: "Files deleted on this PC", Body: who + " deleted " + what + "."}
	}
}

// Subscription is one tray's stream.
type Subscription struct {
	winSession uint32
	wake       chan struct{}

	mu      sync.Mutex
	state   *Snapshot
	notices []Notice
}

// WinSession is the Windows session this stream reports on.
func (s *Subscription) WinSession() uint32 { return s.winSession }

func (s *Subscription) pushState(snap Snapshot) {
	s.mu.Lock()
	s.state = &snap // replaces any state not yet delivered
	s.mu.Unlock()
	s.signal()
}

func (s *Subscription) pushNotice(n Notice) {
	s.mu.Lock()
	s.notices = append(s.notices, n)
	if len(s.notices) > subQueueLimit {
		s.notices = s.notices[len(s.notices)-subQueueLimit:]
	}
	s.mu.Unlock()
	s.signal()
}

func (s *Subscription) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Wake fires when messages are waiting; follow it with Drain.
func (s *Subscription) Wake() <-chan struct{} { return s.wake }

// Drain returns everything waiting: the newest state first (if it changed), then notices in
// order.
func (s *Subscription) Drain() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Everything is taken under the lock, so a pending wake-up has nothing left to announce.
	select {
	case <-s.wake:
	default:
	}
	var out []Message
	if s.state != nil {
		out = append(out, Message{Kind: "state", State: s.state})
		s.state = nil
	}
	for i := range s.notices {
		n := s.notices[i]
		out = append(out, Message{Kind: "notice", Notice: &n})
	}
	s.notices = nil
	return out
}
