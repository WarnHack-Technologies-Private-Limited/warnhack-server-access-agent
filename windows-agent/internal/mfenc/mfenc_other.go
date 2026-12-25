//go:build !windows

package mfenc

import (
	"errors"
	"runtime"
	"time"
)

// Probe always reports unavailable off Windows.
//
// Media Foundation is a Windows API with no counterpart elsewhere. Reporting the stage and
// error rather than an empty result means a caller cannot mistake "wrong platform" for
// "encoder missing on this host" — the two lead to very different decisions.
func Probe(cfg Config) ProbeResult {
	return ProbeResult{
		Stage: "platform",
		Err:   "Media Foundation is Windows-only, built for " + runtime.GOOS,
	}
}

var errNotWindows = errors.New("Media Foundation is Windows-only, built for " + runtime.GOOS)

// Encoder exists off Windows only so callers typecheck on the Linux CI runner. Every method
// fails; none returns a plausible zero value, so "wrong platform" cannot be mistaken for
// "encoded an empty frame".
type Encoder struct{}

// NewEncoder always fails off Windows.
func NewEncoder(cfg Config) (*Encoder, error) { return nil, errNotWindows }

// Encode always fails off Windows.
func (e *Encoder) Encode(nv12 []byte, pts time.Duration) ([]Packet, error) {
	return nil, errNotWindows
}

// Drain always fails off Windows.
func (e *Encoder) Drain() ([]Packet, error) { return nil, errNotWindows }

// Close is a no-op off Windows.
func (e *Encoder) Close() error { return nil }

// ProvidesSamples reports false off Windows.
func (e *Encoder) ProvidesSamples() bool { return false }

// OutputBufferSize reports zero off Windows.
func (e *Encoder) OutputBufferSize() uint32 { return 0 }
