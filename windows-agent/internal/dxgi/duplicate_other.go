//go:build !windows

package dxgi

import (
	"errors"
	"runtime"
)

// Probe always fails off Windows.
//
// Desktop Duplication is a Windows API with no counterpart elsewhere, so there is nothing
// to stub usefully. Returning an error rather than an empty result means a caller cannot
// mistake "not this platform" for "no adapters found".
//
// This file exists so `go build ./...` and `go vet ./...` succeed on the Linux CI runner,
// which is what keeps the agent cross-compilable and the release pipeline unchanged.
func Probe(acquireTimeoutMs uint32) ([]AdapterInfo, error) {
	return nil, errors.New("DXGI Desktop Duplication is Windows-only, built for " + runtime.GOOS)
}

// HResult mirrors the Windows type so the platform-independent structs compile everywhere.
type HResult uint32

func (h HResult) OK() bool                    { return h == 0 }
func (h HResult) Error() string               { return h.String() }
func (h HResult) String() string              { return "HRESULT (non-Windows build)" }
func (h HResult) IsSessionDisconnected() bool { return false }
func (h HResult) IsTimeout() bool             { return false }
func (h HResult) IsAccessLost() bool          { return false }
