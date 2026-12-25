//go:build !windows

package winsession

import (
	"errors"
	"runtime"
)

// errNotWindows keeps the non-Windows build honest: these functions have no meaning
// off Windows, and returning a stub value would let a caller silently believe it had
// enumerated sessions.
var errNotWindows = errors.New("session enumeration is Windows-only, built for " + runtime.GOOS)

// Enumerate always fails off Windows.
//
// This file exists so `go build ./...`, `go vet ./...` and `go test ./...` run on the
// Linux CI runner — the selection rule in winsession.go is pure logic and is tested
// everywhere, while the syscalls are exercised only on Windows.
func Enumerate() ([]Session, error) { return nil, errNotWindows }

// ActiveConsoleSessionID returns 0 off Windows.
func ActiveConsoleSessionID() uint32 { return 0 }

// CurrentSessionID always fails off Windows.
func CurrentSessionID() (uint32, error) { return 0, errNotWindows }
