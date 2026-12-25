package main

import (
	"context"
	"errors"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/clipboard"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/display"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/interactive"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/rdpsession"
)

// runHelper runs one capture session as the in-session helper.
//
// It builds the same HandlerDeps the service does, minus the helper-launch wiring, so
// rdpsession.Handle runs in-process here — which is correct, because this process has
// already been placed in the target session by the service. The Windows secret is never
// passed to a helper: the service performs the interactive logon and the helper only
// streams the already-placed session.
//
// SECURITY: the relay token arrives on the command line, where administrators of this
// PC can see it. It works once and for 60 seconds. The Windows password is not passed at
// all.
func runHelper(ctx context.Context, cfg *config.Config, sessionID, relayURL, relayToken string, expiresIn int) error {
	if sessionID == "" || relayURL == "" || relayToken == "" {
		return errors.New("helper launched without a complete offer")
	}

	log := newLogger(cfg)

	// Before any capture or input call: capture works in physical pixels, so injection
	// must too. See display.EnableDPIAwareness for what goes wrong otherwise.
	if err := display.EnableDPIAwareness(); err != nil {
		log.Warn("could not make the helper DPI aware; pointer input may be offset on a scaled display",
			"error", err.Error())
	}

	offer := gateway.RdpOffer{
		SessionID:    sessionID,
		RelayURL:     relayURL,
		RelayToken:   relayToken,
		ExpiresInSec: expiresIn,
	}

	deps := rdpsession.HandlerDeps{
		NewStack:        newCaptureStack,
		NewEncoder:      rdpsession.NewMediaFoundationEncoder,
		Injector:        rdpsession.WindowsInjector{},
		ReattachDesktop: interactive.ReattachInputDesktop,
		Clipboard:       clipboard.System(),
		FPS:             targetFPS,
		Log:             log,
	}

	// No control connection here: status is the supervising service's responsibility,
	// so reports are dropped rather than fabricated.
	rdpsession.Handle(ctx, &offer, rdpsession.DiscardReporter{}, deps)
	return nil
}
