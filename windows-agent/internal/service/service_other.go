//go:build !windows

package service

import (
	"errors"
	"runtime"
)

// errNotWindows is returned by every SCM operation off Windows.
//
// The Service Control Manager has no counterpart elsewhere, so there is nothing to stub
// usefully. Returning an error rather than pretending to succeed means a caller cannot
// mistake "wrong platform" for "installed".
var errNotWindows = errors.New("the Windows Service Control Manager is unavailable on " + runtime.GOOS)

// IsWindowsService always reports false off Windows.
func IsWindowsService() (bool, error) { return false, nil }

// Run always fails off Windows.
func Run(name string, runner Runner) error { return errNotWindows }

// Install always fails off Windows.
func Install(cfg Config) error { return errNotWindows }

// Uninstall always fails off Windows.
func Uninstall(name string) error { return errNotWindows }

// Start always fails off Windows.
func Start(name string) error { return errNotWindows }

// Stop always fails off Windows.
func Stop(name string) error { return errNotWindows }

// Status always reports unknown off Windows.
func Status(name string) (State, error) { return StateUnknown, errNotWindows }
