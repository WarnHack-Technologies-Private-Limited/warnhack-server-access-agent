// Package service runs the agent as a Windows service and manages its registration.
//
// The Linux server agent gets this from a systemd unit written by an install script. There
// is no equivalent on Windows: service registration, recovery actions, and the
// start/stop protocol all go through the Service Control Manager, so the agent has to do
// it itself.
//
// This file holds the platform-independent configuration and the Runner contract, so the
// shape is visible and testable on any OS. The SCM calls live in service_windows.go.
package service

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Defaults for the service registration.
const (
	// Name is the service name used with sc.exe and in the registry.
	Name = "WarnHackWindowsAgent"
	// DisplayName is what appears in services.msc.
	DisplayName = "WarnHack Windows Agent"
	// Description is the services.msc description.
	Description = "Brokers audited, RBAC-enforced graphical sessions to this host. " +
		"Connects outbound only; opens no listening port."

	// RestartDelay is how long the SCM waits before restarting a crashed service.
	//
	// The agent has to be back within 30 seconds of an unrequested stop, so
	// this must be comfortably under that ceiling rather than equal to it. Five seconds
	// also matches the Linux unit's RestartSec, keeping recovery behaviour consistent
	// across the two agents.
	RestartDelay = 5 * time.Second

	// FailureResetPeriod is how long without a failure before the SCM resets the failure
	// count. A day is long enough that a service crashing every few hours still escalates
	// through the configured actions rather than looking healthy.
	FailureResetPeriod = 24 * time.Hour

	// StopTimeout bounds how long the agent gets to shut down cleanly after the SCM asks.
	//
	// Short on purpose. A graceful drain is meaningless for interactive sessions: the
	// viewer reconnects in under a second, so a long stop just delays the restart while
	// the user stares at a frozen desktop.
	StopTimeout = 10 * time.Second
)

// Runner is the agent's actual work, injected so the service wrapper carries no policy.
//
// Run must return when ctx is cancelled. Returning a non-nil error signals an abnormal
// exit, which is what makes the SCM apply its recovery actions — a clean nil return is
// treated as an intentional stop and will NOT be restarted.
type Runner interface {
	Run(ctx context.Context) error
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context) error

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context) error { return f(ctx) }

// Config describes a service registration.
type Config struct {
	Name        string
	DisplayName string
	Description string
	// ExePath must be absolute: the SCM resolves it with no working directory and no PATH,
	// so a relative path silently fails to start with a misleading error.
	ExePath string
	// Args are appended to the service command line, typically the flag that tells the
	// binary it is running under the SCM rather than interactively.
	Args []string
	// Automatic starts the service at boot.
	Automatic bool
}

// DefaultConfig returns the standard registration for a given executable path.
func DefaultConfig(exePath string) Config {
	return Config{
		Name:        Name,
		DisplayName: DisplayName,
		Description: Description,
		ExePath:     exePath,
		// --service tells the binary it was started by the SCM. Without it the process
		// would try to run interactively, fail to report status, and be killed by the SCM
		// after its start timeout.
		Args:      []string{"--service"},
		Automatic: true,
	}
}

// Validate rejects a configuration the SCM would refuse or mis-handle.
func (c Config) Validate() error {
	if c.Name == "" {
		return errors.New("service name is required")
	}
	if c.ExePath == "" {
		return errors.New("executable path is required")
	}
	if !isAbsWindowsPath(c.ExePath) {
		return fmt.Errorf("executable path must be absolute, got %q: "+
			"the SCM starts services with no working directory", c.ExePath)
	}
	return nil
}

// isAbsWindowsPath reports whether p is an absolute Windows path.
//
// Implemented directly rather than with filepath.IsAbs so the check behaves identically
// when this package is compiled on Linux for tests — filepath.IsAbs on Linux would reject
// `C:\...` and accept `/foo`, which is exactly backwards for validating a Windows service
// registration.
func isAbsWindowsPath(p string) bool {
	// UNC path, e.g. \\server\share\agent.exe
	if len(p) >= 2 && (p[0] == '\\' && p[1] == '\\') {
		return true
	}
	// Drive-letter path, e.g. C:\Program Files\...
	if len(p) >= 3 && isDriveLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func isDriveLetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// State is a service's current state, as reported by the SCM.
type State string

const (
	StateStopped      State = "stopped"
	StateStartPending State = "start_pending"
	StateStopPending  State = "stop_pending"
	StateRunning      State = "running"
	StatePaused       State = "paused"
	StateNotInstalled State = "not_installed"
	StateUnknown      State = "unknown"
)

// ErrNotInstalled means the service is not registered with the SCM.
var ErrNotInstalled = errors.New("service is not installed")

// ErrAlreadyInstalled means a service with that name already exists.
var ErrAlreadyInstalled = errors.New("service is already installed")
