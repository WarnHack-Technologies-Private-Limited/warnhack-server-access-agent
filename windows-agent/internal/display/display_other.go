//go:build !windows

package display

import "runtime"

// Off Windows every entry point fails rather than returning a plausible value, so "wrong platform"
// cannot be mistaken for "this host offers only one mode".

func platformErr() error {
	return &notWindowsError{}
}

type notWindowsError struct{}

func (e *notWindowsError) Error() string {
	return "display mode control is Windows-only, built for " + runtime.GOOS
}

// Current always fails off Windows.
func Current() (Mode, error) { return Mode{}, platformErr() }

// Modes always fails off Windows.
func Modes() ([]Mode, error) { return nil, platformErr() }

// RawModeCount reports zero off Windows.
func RawModeCount() int { return 0 }

// TestMode always fails off Windows.
func TestMode(m Mode) error { return platformErr() }

// SetMode always fails off Windows.
func SetMode(m Mode) error { return platformErr() }

// EnableDPIAwareness is a no-op off Windows: there is no DPI virtualisation to opt out of.
func EnableDPIAwareness() error { return nil }
