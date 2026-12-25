package rdpsession

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/clipboard"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/helper"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/interactive"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/winsession"
)

// StatusReporter reports session progress to the control plane.
//
// Declared here rather than imported from internal/control so this package does not
// depend on the control connection: a session reports status, it does not care what
// carries it. control.Client satisfies it.
type StatusReporter interface {
	SendRdpStatus(s gateway.RdpStatus) error
}

// DiscardReporter drops every status report. It is what the in-session capture helper
// uses: the supervising service owns status reporting and the helper has no control
// connection of its own.
type DiscardReporter struct{}

func (DiscardReporter) SendRdpStatus(gateway.RdpStatus) error { return nil }

// HandlerDeps are the platform pieces a session needs.
//
// Injected rather than referenced directly so the orchestration is testable off Windows,
// where capture, encode and input injection are all unavailable.
type HandlerDeps struct {
	// NewStack builds a capture stack. Called per session because a stack is not
	// restartable — after a desktop switch a fresh one is required.
	NewStack func() (capture.Stack, error)

	NewEncoder func(width, height, fps int) (Encoder, error)

	Injector Injector

	// ReattachDesktop points the capture thread at the desktop now receiving input, so capture
	// can follow a UAC prompt or the lock screen. Nil on the in-process test path.
	ReattachDesktop func() error

	// Clipboard syncs clipboard text with the viewer. Nil disables clipboard sync.
	Clipboard clipboard.Clipboard

	FPS int

	Log *slog.Logger

	// HelperExePath and LaunchHelper wire the capture-helper launch. When LaunchHelper
	// is nil the session runs in-process — that is the helper's own mode (it is already
	// in the right session) and the foreground debug path. The service sets both, so the
	// capture stack moves out of session 0 into the session the desktop lives in.
	HelperExePath string
	LaunchHelper  func(opts helper.Options, asSystem bool) (*helper.Process, error)

	// OnSessionStart and OnSessionEnd report a remote desktop session to the local status tray,
	// so the person at the PC sees who is viewing. Called only on the service path (the one that
	// supervises a helper); the in-process helper and the test paths leave them nil. winSession
	// is the Windows session being shown. Both optional.
	OnSessionStart func(sessionID, viewer string, winSession uint32)
	OnSessionEnd   func(sessionID string)
}

// Handle runs one offer to completion and reports its outcome.
//
// Signature matches control.OfferHandler. It owns the offer's credential: on every exit
// path the secret is cleared, within the five seconds of
// CredentialClearDeadline.
func Handle(ctx context.Context, offer *gateway.RdpOffer, rep StatusReporter, deps HandlerDeps) {
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	log = log.With("sessionId", offer.SessionID)

	// The credential is taken over immediately, so there is exactly one owner of those
	// bytes from here on and exactly one place that clears them.
	var cred *Credential
	if len(offer.WindowsSecret) > 0 {
		cred = NewCredential(offer.WindowsUsername, offer.WindowsSecret)
		// NewCredential took ownership of the backing array; drop this reference so the
		// offer cannot be used as a second path to the same bytes.
		offer.WindowsSecret = nil
	}

	var endedAt time.Time
	defer func() {
		if cred == nil {
			return
		}
		cred.Clear()
		// The deadline is checked rather than asserted in a comment. A breach is
		// logged at error level because it is a security failure, not a hiccup.
		if !endedAt.IsZero() && !cred.ClearedWithin(endedAt, CredentialClearDeadline) {
			log.Error("credential was not cleared within the required window",
				"deadlineSeconds", CredentialClearDeadline.Seconds())
		}
	}()

	report := func(s gateway.RdpStatus) {
		s.SessionID = offer.SessionID
		if err := rep.SendRdpStatus(s); err != nil {
			// A status that cannot be delivered is not fatal to the session, but it does
			// mean the control plane will fall back on its own timeout, so it is worth a
			// log line.
			log.Warn("could not report session status",
				"state", s.State, "error", err.Error())
		}
	}

	report(gateway.RdpStatus{State: gateway.StateJoining})

	if deps.NewStack == nil || deps.NewEncoder == nil {
		endedAt = time.Now()
		log.Error("session dependencies are not configured on this build")
		report(gateway.RdpStatus{State: gateway.StateFailed, Category: "capture-failure"})
		return
	}

	// ── Run ─────────────────────────────────────────────────────
	// The service (session 0) performs the logon and placement, then supervises a
	// helper placed in the target session. The helper, the Linux test runner, and a
	// foreground debug run take the in-process path below.
	if deps.LaunchHelper != nil {
		endedAt = runAsService(ctx, offer, rep, log, deps, cred)
		return
	}

	// The session's authorization expiry bounds how long it may run. Enforcement is the
	// control plane's job, but honouring it here means the agent stops capturing at the
	// same moment rather than streaming into a session the platform has closed.
	runCtx := ctx
	if offer.ExpiresInSec > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(offer.ExpiresInSec)*time.Second)
		defer cancel()
	}

	stack, err := deps.NewStack()
	if err != nil {
		endedAt = time.Now()
		// A host with no usable capture stack is the documented unavailable case, not a
		// crash: the platform records the host as not RDP-capable.
		log.Error("no usable capture stack", "error", err.Error())
		report(gateway.RdpStatus{State: gateway.StateFailed, Category: "capture-failure"})
		return
	}

	fps := deps.FPS
	if fps <= 0 {
		fps = 30
	}

	session, err := NewSession(RelayConfig{
		SessionID:       offer.SessionID,
		RelayBaseURL:    offer.RelayURL,
		RelayToken:      offer.RelayToken,
		Stack:           stack,
		RebuildStack:    deps.NewStack,
		ReattachDesktop: deps.ReattachDesktop,
		NewEncoder:      deps.NewEncoder,
		Injector:        deps.Injector,
		Clipboard:       deps.Clipboard,
		FPS:             fps,
		Log:             log,
	})
	if err != nil {
		endedAt = time.Now()
		_ = stack.Close()
		log.Error("could not build the session", "error", err.Error())
		report(gateway.RdpStatus{State: gateway.StateFailed, Category: "relay-failure"})
		return
	}

	runErr := session.Run(runCtx)
	endedAt = time.Now()
	sent, dropped := session.Stats()

	if runErr != nil {
		category := categorise(runErr)
		log.Error("session ended with an error",
			"error", runErr.Error(), "category", category,
			"framesSent", sent, "framesDropped", dropped)
		report(gateway.RdpStatus{State: gateway.StateFailed, Category: category})
		return
	}

	log.Info("session ended", "framesSent", sent, "framesDropped", dropped)
	report(gateway.RdpStatus{State: gateway.StateEnded})
}

// runAsService performs the credential logon, chooses the target session and desktop,
// repairs a disconnected session, and then runs the capture via a helper placed in that
// session. It is the service-side orchestration the in-process path does not need.
func runAsService(ctx context.Context, offer *gateway.RdpOffer, rep StatusReporter, log *slog.Logger, deps HandlerDeps, cred *Credential) time.Time {
	ended := time.Now()

	var loggedInSessionID uint32
	if cred != nil {
		// Username() is read before Use() on purpose: Use holds the credential mutex
		// while the callback runs, and calling Username() inside the callback would
		// deadlock on that same mutex.
		username := cred.Username()
		logonErr := cred.Use(func(secret []byte) error {
			user, domain := splitUsername(username)
			sid, err := logonInteractive(user, domain, secret)
			if err == nil {
				loggedInSessionID = sid
			}
			return err
		})
		if logonErr != nil {
			log.Error("interactive logon failed", "error", logonErr.Error())
			_ = rep.SendRdpStatus(gateway.RdpStatus{SessionID: offer.SessionID, State: gateway.StateFailed, Category: "logon-failure"})
			return ended
		}
		log.Info("interactive logon succeeded", "username", username, "sessionId", loggedInSessionID)
	}

	sessions, enumErr := winsession.Enumerate()
	if enumErr != nil {
		log.Warn("session enumeration failed", "error", enumErr.Error())
	}
	placement, placeErr := interactive.Decide(sessions, loggedInSessionID)
	if placeErr != nil {
		log.Error("no capturable session", "error", placeErr.Error())
		_ = rep.SendRdpStatus(gateway.RdpStatus{SessionID: offer.SessionID, State: gateway.StateFailed, Category: "capture-failure"})
		return ended
	}
	if placement.Disconnected {
		if err := interactive.RepairDisconnected(placement.SessionID); err != nil {
			log.Warn("tscon repair failed", "sessionId", placement.SessionID, "error", err.Error())
		}
	}

	runCtx := ctx
	if offer.ExpiresInSec > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(offer.ExpiresInSec)*time.Second)
		defer cancel()
	}

	return runViaHelper(runCtx, offer, rep, log, deps, placement)
}

// runViaHelper launches the capture helper into the chosen session and supervises it,
// reporting the outcome as this process's own status.
//
// The helper runs the same Handle in-process with LaunchHelper nil, so it does not
// recurse into another launch. The helper's own status reports are discarded; this
// process is the reporter.
func runViaHelper(ctx context.Context, offer *gateway.RdpOffer, rep StatusReporter, log *slog.Logger, deps HandlerDeps, placement interactive.Placement) time.Time {
	ended := time.Now()

	if deps.HelperExePath == "" {
		log.Error("helper launch configured without an executable path")
		_ = rep.SendRdpStatus(gateway.RdpStatus{SessionID: offer.SessionID, State: gateway.StateFailed, Category: "capture-failure"})
		return ended
	}

	opts := helper.Options{
		SessionID: placement.SessionID,
		ExePath:   deps.HelperExePath,
		Args: []string{
			"--rdp-helper",
			"--session-id=" + offer.SessionID,
			"--relay-url=" + offer.RelayURL,
			"--relay-token=" + offer.RelayToken,
			"--expires-in=" + strconv.Itoa(offer.ExpiresInSec),
		},
		Desktop: placement.Desktop,
	}

	p, err := deps.LaunchHelper(opts, placement.AsSystem)
	if err != nil {
		log.Error("could not launch capture helper", "error", err.Error())
		_ = rep.SendRdpStatus(gateway.RdpStatus{SessionID: offer.SessionID, State: gateway.StateFailed, Category: "capture-failure"})
		return ended
	}
	defer p.Close()
	log.Info("capture helper launched", "pid", p.PID, "sessionId", p.SessionID, "desktop", placement.Desktop)

	// Tell the person at the PC a session has begun, and clear it however this function returns —
	// the helper is now capturing their desktop.
	if deps.OnSessionStart != nil {
		deps.OnSessionStart(offer.SessionID, offer.ViewerName, placement.SessionID)
	}
	if deps.OnSessionEnd != nil {
		defer deps.OnSessionEnd(offer.SessionID)
	}

	code, waitErr := p.Wait()
	ended = time.Now()
	if waitErr != nil || code != 0 {
		log.Error("capture helper exited abnormally", "code", code, "error", waitErr)
		_ = rep.SendRdpStatus(gateway.RdpStatus{SessionID: offer.SessionID, State: gateway.StateFailed, Category: "capture-failure"})
		return ended
	}

	log.Info("capture helper exited cleanly")
	_ = rep.SendRdpStatus(gateway.RdpStatus{SessionID: offer.SessionID, State: gateway.StateEnded})
	return ended
}

// categorise maps a session failure onto a termination category.
//
// The categories are a closed set shared with the control plane and the viewer
// and the web app, so an unrecognised failure maps to the
// nearest honest member rather than inventing a new string the other side would not
// understand.
func categorise(err error) string {
	switch {
	case errors.Is(err, capture.ErrDesktopSwitched), errors.Is(err, capture.ErrWrongDesktop):
		// The desktop moved out from under the capture — a UAC prompt or a lock screen.
		// capture-failure is accurate: capture stopped working.
		return "capture-failure"
	case errors.Is(err, capture.ErrNoDisplaySurface),
		errors.Is(err, capture.ErrDuplicationBusy),
		errors.Is(err, capture.ErrUnsupported):
		return "capture-failure"
	default:
		// Anything reaching here failed on the relay connection: the dial, the
		// handshake, or a read or write mid-stream.
		return "relay-failure"
	}
}
