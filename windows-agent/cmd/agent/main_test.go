package main

import (
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/enroll"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/stack"
)

// The recorded RDP capability depends on a usable capture stack, and
// is never inferred from the operating system family. The failure
// this guards against is quiet: a host advertised as RDP-capable with nothing to capture
// with is offered sessions that always fail, and the user sees a connect button that
// never works.
func TestCapabilitiesFollowTheCaptureStackNotTheOS(t *testing.T) {
	caps := detectCapabilities()
	hasRDP := false
	for _, c := range caps {
		if c == enroll.CapabilityRDP {
			hasRDP = true
		}
	}

	stacksAvailable := len(preferredStacks()) > 0
	if hasRDP != stacksAvailable {
		t.Errorf("rdp capability reported = %t but %d capture stacks are registered",
			hasRDP, len(preferredStacks()))
	}

	// On a platform with no capture stacks compiled in — which is every non-Windows
	// build — the capability must be absent rather than assumed from the binary's name.
	if len(stack.Candidates()) == 0 && hasRDP {
		t.Error("rdp reported with no registered capture stacks")
	}
}

// Empty, not nil. enroll.Platform.Capabilities is marshalled without omitempty, so nil
// becomes JSON null while an empty slice becomes []. The backend distinguishes "reported
// none" from "never reported", and null is the wrong one of those.
func TestDetectCapabilitiesReturnsAnEmptySliceNotNil(t *testing.T) {
	if detectCapabilities() == nil {
		t.Error("detectCapabilities returned nil; it must return an empty slice")
	}
}

// Every capability reported must be one the backend recognises: enroll.Platform.Validate
// rejects an unknown one, and a typo would otherwise be read as "not rdp".
func TestReportedCapabilitiesValidate(t *testing.T) {
	p := enroll.Platform{
		OsFamily:     enroll.OsFamilyWindows,
		OsVersion:    "10.0.20348",
		Arch:         "amd64",
		Capabilities: detectCapabilities(),
	}
	if err := p.Validate(); err != nil {
		t.Errorf("the capabilities this agent reports do not validate: %v", err)
	}
}

// DXGI must be preferred over GDI. Desktop Duplication was measured
// at roughly a sixth of GDI's bandwidth and a fiftieth of its CPU, because it delivers a
// frame only when the desktop changes. Preference order is stated explicitly rather than
// taken from Candidates(), which is sorted by name — "dxgi" preceding "gdi"
// alphabetically is a coincidence, and relying on it would reverse silently on a rename.
func TestPreferredStacksPutsDXGIFirst(t *testing.T) {
	names := preferredStacks()

	dxgiAt, gdiAt := -1, -1
	for i, n := range names {
		switch n {
		case "dxgi":
			dxgiAt = i
		case "gdi":
			gdiAt = i
		}
	}
	if dxgiAt >= 0 && gdiAt >= 0 && dxgiAt > gdiAt {
		t.Errorf("preference order is %v; dxgi must come before gdi", names)
	}

	// Only names actually registered on this platform may be listed, or newCaptureStack
	// would try to build one that does not exist.
	registered := map[string]bool{}
	for _, c := range stack.Candidates() {
		registered[c.Name] = true
	}
	for _, n := range names {
		if !registered[n] {
			t.Errorf("preferredStacks lists %q, which is not registered on this platform", n)
		}
	}
}

// stackNames feeds --status and a log line, both of which read better with [] than
// <nil>.
func TestStackNamesNeverReturnsNil(t *testing.T) {
	if stackNames() == nil {
		t.Error("stackNames returned nil")
	}
}

// On a host with nothing to capture with, building a stack must fail with the unsupported
// sentinel so the handler reports capture-failure rather than panicking on a nil stack.
func TestNewCaptureStackFailsCleanlyWithNoStacks(t *testing.T) {
	if len(preferredStacks()) > 0 {
		t.Skip("this platform has capture stacks registered")
	}
	s, err := newCaptureStack()
	if err == nil {
		t.Fatal("newCaptureStack succeeded with no registered stacks")
	}
	if s != nil {
		t.Error("newCaptureStack returned a stack alongside an error")
	}
}
