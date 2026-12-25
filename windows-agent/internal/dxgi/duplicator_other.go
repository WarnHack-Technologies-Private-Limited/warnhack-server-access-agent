//go:build !windows

package dxgi

import (
	"errors"
	"runtime"
	"time"
)

var errNotWindows = errors.New("DXGI Desktop Duplication is Windows-only, built for " + runtime.GOOS)

// Duplicator exists off Windows only so callers typecheck on the Linux CI runner. Every method
// fails; none returns a plausible-looking zero value, because a caller must not be able to
// mistake "wrong platform" for "captured a black frame".
type Duplicator struct{}

// Open always fails off Windows.
func Open(output int) (*Duplicator, error) { return nil, errNotWindows }

// Next always fails off Windows.
func (d *Duplicator) Next(dst []byte, timeout time.Duration) (Frame, error) {
	return Frame{}, errNotWindows
}

// Size reports nothing off Windows.
func (d *Duplicator) Size() (width, height int) { return 0, 0 }

// Adapter reports nothing off Windows.
func (d *Duplicator) Adapter() string { return "" }

// Output reports nothing off Windows.
func (d *Duplicator) Output() string { return "" }

// InSystemMemory reports false off Windows.
func (d *Duplicator) InSystemMemory() bool { return false }

// BufferSize reports zero off Windows.
func (d *Duplicator) BufferSize() int { return 0 }

// Close is a no-op off Windows.
func (d *Duplicator) Close() error { return nil }
