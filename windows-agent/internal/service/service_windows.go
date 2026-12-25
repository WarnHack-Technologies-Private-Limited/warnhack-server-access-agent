//go:build windows

package service

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// IsWindowsService reports whether this process was started by the Service Control Manager.
//
// Used to decide between Run and an interactive foreground run, so the same binary works
// both ways without the caller guessing.
func IsWindowsService() (bool, error) {
	return svc.IsWindowsService()
}

// handler bridges the SCM's start/stop protocol to a Runner.
type handler struct {
	runner Runner
	// exitOnError makes an abnormal Runner exit surface as a non-zero service exit code.
	// That is what triggers the SCM's recovery actions; a clean exit is treated as an
	// intentional stop and is deliberately NOT restarted.
	exitOnError bool
}

// Execute implements svc.Handler.
//
// The SCM requires status transitions to be reported promptly: it will kill a service that
// does not reach Running within its start timeout, and a service that does not acknowledge
// a stop request looks hung in services.msc.
func (h *handler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown

	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- h.runner.Run(ctx) }()

	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-runErr:
			// The agent stopped on its own. A non-nil error is an abnormal exit and must
			// be reported as such, otherwise the SCM considers the stop intentional and
			// the recovery actions never fire — the service would simply stay down.
			if err != nil && h.exitOnError {
				s <- svc.Status{State: svc.Stopped}
				return false, 1
			}
			s <- svc.Status{State: svc.Stopped}
			return false, 0

		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				// Must echo the current status back or services.msc shows the service as
				// not responding.
				s <- req.CurrentStatus

			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()

				select {
				case <-runErr:
					// A stop the administrator asked for is always reported as a clean
					// exit, whatever the runner returned. Reporting failure here would
					// make the SCM restart a service somebody deliberately stopped.
					s <- svc.Status{State: svc.Stopped}
					return false, 0
				case <-time.After(StopTimeout):
					// The runner did not finish in time. Stop anyway rather than hanging
					// in StopPending, which is what makes a service unkillable without a
					// reboot.
					s <- svc.Status{State: svc.Stopped}
					return false, 0
				}

			default:
				// Unexpected control codes are ignored rather than treated as a stop.
			}
		}
	}
}

// Run executes the agent under the Service Control Manager.
//
// Only valid when started by the SCM; call IsWindowsService first.
func Run(name string, runner Runner) error {
	return svc.Run(name, &handler{runner: runner, exitOnError: true})
}

// Install registers the service and configures its recovery actions.
func Install(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager (are you elevated?): %w", err)
	}
	defer m.Disconnect()

	// Refuse rather than silently reconfiguring: an existing service may be running and
	// mid-session, and replacing it out from under a live session is worse than an error.
	if s, err := m.OpenService(cfg.Name); err == nil {
		s.Close()
		return ErrAlreadyInstalled
	}

	startType := uint32(mgr.StartManual)
	if cfg.Automatic {
		startType = mgr.StartAutomatic
	}

	s, err := m.CreateService(cfg.Name, cfg.ExePath, mgr.Config{
		DisplayName: cfg.DisplayName,
		Description: cfg.Description,
		StartType:   startType,
		// LocalSystem is required: the agent must launch a helper into another user's
		// session, which needs SeTcbPrivilege. A less privileged account cannot do it.
		ServiceStartName: "LocalSystem",
		// Restart promptly after a crash rather than waiting out the default backoff.
		ErrorControl: mgr.ErrorNormal,
	}, cfg.Args...)
	if err != nil {
		return fmt.Errorf("create service %q: %w", cfg.Name, err)
	}
	defer s.Close()

	// An unrequested stop must be followed by a restart within 30
	// seconds. Three restart actions so a transient fault recovers repeatedly rather than
	// giving up after the first two, which is the SCM default.
	recovery := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: RestartDelay},
		{Type: mgr.ServiceRestart, Delay: RestartDelay},
		{Type: mgr.ServiceRestart, Delay: RestartDelay},
	}
	if err := s.SetRecoveryActions(recovery, uint32(FailureResetPeriod/time.Second)); err != nil {
		// Not fatal: the service is installed and will run. But without recovery actions
		// a crash leaves it down until someone notices, so say so loudly.
		return fmt.Errorf("service %q installed but recovery actions could not be set "+
			"(a crash will not auto-restart): %w", cfg.Name, err)
	}
	return nil
}

// Uninstall stops and removes the service.
func Uninstall(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager (are you elevated?): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return ErrNotInstalled
	}
	defer s.Close()

	// Stop first if running. A delete on a running service is deferred until it stops,
	// leaving the name reserved and a reinstall failing with "marked for deletion" —
	// a confusing state to land a user in.
	if status, err := s.Query(); err == nil && status.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err == nil {
			waitForState(s, svc.Stopped, StopTimeout)
		}
	}

	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service %q: %w", name, err)
	}
	return nil
}

// Start starts an installed service and waits for it to reach Running.
func Start(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return ErrNotInstalled
	}
	defer s.Close()

	if err := s.Start(); err != nil {
		return fmt.Errorf("start service %q: %w", name, err)
	}
	if !waitForState(s, svc.Running, 30*time.Second) {
		return fmt.Errorf("service %q did not reach the running state within 30s", name)
	}
	return nil
}

// Stop stops an installed service and waits for it to reach Stopped.
func Stop(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return ErrNotInstalled
	}
	defer s.Close()

	if _, err := s.Control(svc.Stop); err != nil {
		return fmt.Errorf("stop service %q: %w", name, err)
	}
	if !waitForState(s, svc.Stopped, StopTimeout+5*time.Second) {
		return fmt.Errorf("service %q did not stop within the timeout", name)
	}
	return nil
}

// Status reports the service's current state.
func Status(name string) (State, error) {
	m, err := mgr.Connect()
	if err != nil {
		return StateUnknown, fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return StateNotInstalled, nil
	}
	defer s.Close()

	status, err := s.Query()
	if err != nil {
		return StateUnknown, fmt.Errorf("query service %q: %w", name, err)
	}
	return mapState(status.State), nil
}

func mapState(s svc.State) State {
	switch s {
	case svc.Stopped:
		return StateStopped
	case svc.StartPending:
		return StateStartPending
	case svc.StopPending:
		return StateStopPending
	case svc.Running:
		return StateRunning
	case svc.Paused:
		return StatePaused
	default:
		return StateUnknown
	}
}

// waitForState polls until the service reaches want, or the timeout elapses.
func waitForState(s *mgr.Service, want svc.State, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := s.Query()
		if err == nil && status.State == want {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}
