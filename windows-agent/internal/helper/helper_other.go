//go:build !windows

package helper

import (
	"errors"
	"runtime"
)

var errNotWindows = errors.New("launching into a Windows session is unavailable on " + runtime.GOOS)

// Process is a launched helper.
type Process struct {
	PID       uint32
	SessionID uint32
}

// Close is a no-op off Windows.
func (p *Process) Close() {}

// Terminate always fails off Windows.
func (p *Process) Terminate() error { return errNotWindows }

// Wait always fails off Windows.
func (p *Process) Wait() (uint32, error) { return 0, errNotWindows }

// Launch always fails off Windows.
//
// Returning an error rather than a fake Process means a caller cannot mistake "wrong
// platform" for "launched successfully" — the supervision loop would otherwise sit waiting
// on a process that never existed.
func Launch(opts Options) (*Process, error) { return nil, errNotWindows }

// LaunchAsSystem always fails off Windows.
func LaunchAsSystem(opts Options) (*Process, error) { return nil, errNotWindows }

// CurrentProcessSessionID always fails off Windows.
func CurrentProcessSessionID() (uint32, error) { return 0, errNotWindows }

// HasTcbPrivilege always reports false off Windows.
func HasTcbPrivilege() bool { return false }
