//go:build !windows

package input

import (
	"errors"
	"runtime"
	"time"
)

var errNotWindows = errors.New("input injection is Windows-only, built for " + runtime.GOOS)

// CurrentScreen returns a zero Screen off Windows.
//
// Zero is deliberately invalid, so Normalize refuses rather than silently producing
// coordinates that would put the pointer in the corner.
func CurrentScreen() Screen { return Screen{} }

// Inject always fails off Windows.
func Inject(events []Event, screen Screen) error { return errNotWindows }

// CursorPos always fails off Windows.
func CursorPos() (int32, int32, error) { return 0, 0, errNotWindows }

// Measure always fails off Windows.
func Measure(e Event, screen Screen) (time.Duration, error) { return 0, errNotWindows }

// SendSAS always fails off Windows.
func SendSAS() error { return errNotWindows }

// EnsureSASPolicy is a no-op off Windows.
func EnsureSASPolicy() (bool, error) { return false, nil }
