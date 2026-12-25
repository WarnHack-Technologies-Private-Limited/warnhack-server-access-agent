// Command agent is the WarnHack Windows server agent.
//
// It brokers browser-delivered graphical sessions to a Windows desktop. All of its
// connections are outbound: a control connection to the WarnHack gateway and, per
// session, a data connection to the RDP relay. It binds no listening socket.
// Over the control connection it also serves the file manager and reports metrics.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/buildinfo"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/control"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/enroll"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/files"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/helper"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/input"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/metrics"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/platform"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/protect"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/rdpsession"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/service"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/stack"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/status"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/tray"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/traysup"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/winsession"
)

// enrollTimeout bounds a registration attempt.
//
// The whole install may take 120 seconds, and a rejected token has to end it within 30. A 30-second ceiling on the HTTP call keeps both
// reachable while leaving room for the service registration around it.
const enrollTimeout = 30 * time.Second

// targetFPS is the capture and encode rate.
//
// The agent uses built-in defaults and takes no user-supplied tuning
// values, so this is a constant rather than a configuration knob.
const targetFPS = 30

func main() {
	var (
		showVersion = flag.Bool("version", false, "print the version and exit")
		register    = flag.Bool("register", false, "enroll with the gateway using INSTALL_TOKEN and exit")
		status      = flag.Bool("status", false, "print local agent status and exit")
		uninstall   = flag.Bool("uninstall", false, "remove the service and local state and exit")
		installSvc  = flag.Bool("install-service", false, "register the Windows service and exit")
		runAsSvc    = flag.Bool("service", false, "run under the Service Control Manager (set by the SCM, not by hand)")
		trayMode    = flag.Bool("tray", false, "run the status tray icon in the signed-in session (set by the service, not by hand)")
		rdpHelper   = flag.Bool("rdp-helper", false, "run one capture session as the in-session helper (set by the service, not by hand)")
		helperSess  = flag.String("session-id", "", "RDP session id (helper only)")
		helperRelay = flag.String("relay-url", "", "relay base url (helper only)")
		helperToken = flag.String("relay-token", "", "single-use relay token (helper only)")
		helperExp   = flag.Int("expires-in", 0, "session expiry seconds (helper only)")
	)
	flag.Parse()

	// --version must not touch the filesystem, the network, or the platform gate:
	// an operator on an unsupported host still needs to be able to ask what they
	// have installed.
	if *showVersion {
		// runtime.GOOS/GOARCH, not os.Getenv("GOOS"). The Linux server agent reads
		// the environment here and consequently prints an empty platform.
		fmt.Printf("warnhack-windows-agent %s (%s/%s)\n", buildinfo.Version, runtime.GOOS, runtime.GOARCH)
		return
	}

	// Outside the supported set, report the unsupported-platform
	// category, exit non-zero, register no service, and enroll no server record.
	// This gate runs before anything that could create state.
	info, err := platform.Detect()
	if err != nil {
		var unsupported *platform.UnsupportedError
		if errors.As(err, &unsupported) {
			fmt.Fprintf(os.Stderr, "error: %s\n", unsupported.Category)
			fmt.Fprintf(os.Stderr, "  %s\n", unsupported.Detail)
		} else {
			fmt.Fprintf(os.Stderr, "error: platform detection failed\n")
		}
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		// Configuration errors can name a local path; they must not leak into any
		// API response, only onto the operator's console.
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	switch {
	case *status:
		printStatus(cfg, info)
	case *trayMode:
		// Launched by the service into each signed-in session. It only displays status read from
		// the service over a local pipe; it exits quietly if that pipe is unavailable.
		if err := tray.Run(context.Background(), newLogger(cfg)); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case *rdpHelper:
		// Launched by the service into the target session. Runs exactly one session
		// and exits; status is the supervising service's to report.
		if err := runHelper(context.Background(), cfg, *helperSess, *helperRelay, *helperToken, *helperExp); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case *installSvc:
		if err := installService(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case *uninstall:
		if err := uninstallService(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case *register:
		if err := registerAgent(cfg, info); err != nil {
			// Name the rejection category without internal
			// detail. The error values from internal/enroll are already category-level.
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case *runAsSvc:
		if err := service.Run(service.Name, service.RunnerFunc(func(ctx context.Context) error {
			return agentLoop(ctx, cfg)
		})); err != nil {
			// Nothing can be printed usefully here: under the SCM there is no console.
			// The error is surfaced through the service exit code instead.
			os.Exit(1)
		}
	default:
		// Foreground run. The same loop the service runs, with console logging and
		// Ctrl-C handling, which is how an operator diagnoses a host without reading
		// the Windows event log.
		if err := runForeground(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	}
}

// runForeground runs the agent loop until interrupted.
func runForeground(cfg *config.Config) error {
	if !cfg.IsRegistered() {
		return errors.New("this agent is not enrolled; run --register with INSTALL_TOKEN set")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return agentLoop(ctx, cfg)
}

// agentLoop maintains the control connection and serves the sessions it offers.
//
// Returns nil when the context is cancelled, which is what lets the SCM stop the service
// promptly. A nil return marks the stop as intentional so the recovery actions do not
// restart a service somebody deliberately stopped.
func agentLoop(ctx context.Context, cfg *config.Config) error {
	log := newLogger(cfg)

	if !cfg.IsRegistered() {
		// Under the SCM there is no console, so this must be a log line rather than a
		// stderr print. Returning an error rather than nil so the SCM records a failure:
		// an unenrolled service is not a working one.
		log.Error("not enrolled: run --register with INSTALL_TOKEN set")
		return errors.New("agent is not enrolled")
	}

	// At every start, so that installs from before this existed are closed after an update.
	// Before the tray starts, which needs the program's permissions to be in place.
	if err := protectFolder(cfg); err != nil {
		log.Error("the agent folder is not fully restricted to administrators",
			"folder", cfg.BaseDir, "error", err.Error())
	}

	// The browser's Ctrl+Alt+Del button relies on SendSAS, which Windows refuses unless this
	// policy lets services generate the sequence. Set here, at service start, so existing
	// installs pick it up on the next restart rather than needing a reinstall.
	if changed, err := input.EnsureSASPolicy(); err != nil {
		log.Warn("could not enable software SAS generation; Ctrl+Alt+Del from the browser will not work",
			"error", err.Error())
	} else if changed {
		log.Info("enabled SoftwareSASGeneration for services so the browser can send Ctrl+Alt+Del")
	}

	// The status hub collects what the person at the PC is shown by the tray: whether the agent
	// is connected, who is viewing the desktop, and when files move. Serve publishes it on a
	// local pipe; the supervisor keeps a tray running in each signed-in session.
	hub := status.NewHub(buildinfo.Version, 0)
	go func() {
		if err := status.Serve(ctx, hub, log); err != nil {
			log.Warn("status pipe server stopped", "error", err.Error())
		}
	}()
	if exe, err := os.Executable(); err == nil {
		go traysup.New(exe, log).Run(ctx)
	}

	deps := rdpsession.HandlerDeps{
		NewStack:   newCaptureStack,
		NewEncoder: rdpsession.NewMediaFoundationEncoder,
		Injector:   rdpsession.WindowsInjector{},
		FPS:        targetFPS,
		Log:        log,
		// Report sessions to the tray so the signed-in user sees who is viewing their desktop.
		OnSessionStart: func(sessionID, viewer string, winSession uint32) {
			hub.SessionStarted(status.RemoteSession{ID: sessionID, Viewer: viewer, WinSession: winSession})
		},
		OnSessionEnd: func(sessionID string) { hub.SessionEnded(sessionID) },
	}
	// The service runs in session 0 and cannot capture; wire the helper launch so a
	// session runs in a helper process placed in the session that owns the desktop.
	if exe, err := os.Executable(); err == nil {
		deps.HelperExePath = exe
	}
	deps.LaunchHelper = func(opts helper.Options, asSystem bool) (*helper.Process, error) {
		if asSystem {
			return helper.LaunchAsSystem(opts)
		}
		return helper.Launch(opts)
	}

	renewer, err := enroll.NewClient(cfg.GatewayURL, enrollTimeout)
	if err != nil {
		log.Error("could not build the renewal client", "error", err.Error())
		return err
	}

	client, err := control.New(control.Config{
		GatewayURL:   cfg.GatewayURL,
		AgentID:      cfg.AgentID,
		AgentToken:   cfg.AgentToken,
		SigningKey:   cfg.CommandSigningKey,
		AgentVersion: buildinfo.Version,
		Log:          log,
		OnOffer: func(ctx context.Context, offer *gateway.RdpOffer, rep control.StatusReporter) {
			rdpsession.Handle(ctx, offer, rep, deps)
		},
		OnConnected:    func() { hub.SetGateway(status.GatewayConnected) },
		OnReconnecting: func() { hub.SetGateway(status.GatewayReconnecting) },
		OnRejected:     func() { hub.SetGateway(status.GatewayRejected) },
		RotateToken:    renewer.RotateToken,
		SaveToken:      cfg.SaveToken,
		OrgID:          cfg.OrgID,
		ServerID:       cfg.ServerID,
		Capabilities:   detectCapabilities(),
		// File operations run as the signed-in Windows user, never as this service's SYSTEM
		// account — see files.FS.
		NewFiles: func(send func([]byte) error) control.FileService {
			h := files.NewHandler(files.NewUserFS(log), send, log)
			// Tell the tray in the acting user's session when files move, so the person sees it.
			h.Activity = func(who, action, name string) {
				hub.FileActivity(activeUserSession(), who, action, name)
			}
			return h
		},
		Metrics: metrics.NewCollector(log).Collect,
	})
	if err != nil {
		log.Error("could not build the control client", "error", err.Error())
		return err
	}

	log.Info("agent starting",
		"version", buildinfo.Version,
		"gateway", cfg.GatewayURL,
		"agentId", cfg.AgentID,
		"captureStacks", stackNames(),
	)
	return client.Run(ctx)
}

// protectFolder restricts the agent's folder to SYSTEM and Administrators. An error is
// reported and never stops the agent.
func protectFolder(cfg *config.Config) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return protect.Folder(cfg.BaseDir, exe)
}

// activeUserSession is the Windows session whose desktop is in use, used to route a file-activity
// notice to the right user's tray. 0 when it cannot be determined (and off Windows), which the
// hub treats as "no tray hears it" rather than showing it to the wrong user.
func activeUserSession() uint32 {
	sessions, err := winsession.Enumerate()
	if err != nil {
		return 0
	}
	if s, err := winsession.Select(sessions); err == nil {
		return s.ID
	}
	return 0
}

// newCaptureStack builds the preferred capture stack for this host.
//
// DXGI first: it was measured at roughly a sixth of GDI's bandwidth
// and a fiftieth of its CPU, because Desktop Duplication delivers a frame only when the
// desktop actually changes while a GDI blit copies the screen on every tick. GDI is the
// fallback for hosts where Desktop Duplication is unavailable — a session hosted on a
// basic display adapter, for instance.
func newCaptureStack() (capture.Stack, error) {
	for _, name := range preferredStacks() {
		s, err := stack.New(name)
		if err == nil {
			return s, nil
		}
	}
	// Distinguished from a capture failure mid-session: there is nothing to capture with
	// on this host at all, which is what makes it report as not RDP-capable.
	return nil, capture.ErrUnsupported
}

// preferredStacks lists capture stack names in preference order, filtered to the ones
// actually registered on this platform.
func preferredStacks() []string {
	available := map[string]bool{}
	for _, c := range stack.Candidates() {
		available[c.Name] = true
	}

	var out []string
	// Preference order is fixed here rather than taken from Candidates(), which is
	// sorted by name — and "dxgi" sorting before "gdi" alphabetically is a coincidence,
	// not a decision. Relying on it would silently reverse if a stack were renamed.
	for _, name := range []string{"dxgi", "gdi"} {
		if available[name] {
			out = append(out, name)
		}
	}
	return out
}

func stackNames() []string {
	names := preferredStacks()
	if names == nil {
		return []string{}
	}
	return names
}

// registerAgent enrolls this host and persists the returned identity.
func registerAgent(cfg *config.Config, info platform.Info) error {
	if cfg.InstallToken == "" {
		// No token. Named as a category, with no internal
		// detail.
		return errors.New("token-missing: set INSTALL_TOKEN to the registration token from the dashboard")
	}

	client, err := enroll.NewClient(cfg.GatewayURL, enrollTimeout)
	if err != nil {
		return err
	}

	caps := detectCapabilities()
	p := &enroll.Platform{
		OsFamily:     enroll.OsFamilyWindows,
		OsVersion:    info.Version,
		OsBuild:      info.Build,
		Arch:         info.Arch,
		Capabilities: caps,
	}
	if err := p.Validate(); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), enrollTimeout)
	defer cancel()

	creds, err := client.Register(ctx, cfg.InstallToken, enroll.Request{
		Hostname: cfg.AgentName,
		OrgID:    cfg.OrgID,
		ServerID: cfg.ServerID,
		Platform: p,
		// The version reported here must equal what --version prints.
		// Both read buildinfo.Version, so they cannot drift.
		Metadata: map[string]any{"version": buildinfo.Version},
	})
	if err != nil {
		switch {
		case errors.Is(err, enroll.ErrTokenRejected):
			// Retrying a dead token with backoff forever presents as a broken agent
			// rather than an expired credential, so this is terminal by design.
			return errors.New("token-rejected: the registration token is unrecognised, expired, or already used")
		case errors.Is(err, enroll.ErrRateLimited):
			return errors.New("rate-limited: too many registration attempts; wait and retry")
		}
		return err
	}

	// Before the credentials are written.
	if err := os.MkdirAll(cfg.BaseDir, 0o700); err == nil {
		warnUnprotected(cfg)
	}
	if err := cfg.SaveRegistration(config.Registration{
		AgentID:           creds.AgentID,
		AgentToken:        creds.AgentToken,
		CommandSigningKey: creds.CommandSigningKey,
	}); err != nil {
		return err
	}

	fmt.Printf("enrolled as %s\n", creds.AgentID)
	fmt.Printf("  gateway:      %s\n", cfg.GatewayURL)
	fmt.Printf("  capabilities: %v\n", caps)
	fmt.Printf("  config:       %s\n", cfg.ConfigPath)
	if creds.CommandSigningKey == "" {
		// Without it every RDP_OFFER is refused, so this must not pass unremarked.
		fmt.Fprintln(os.Stderr, "warning: the gateway returned no command signing key; "+
			"desktop sessions will be refused until this agent re-enrolls")
	}
	// Neither the agent token nor the signing key is printed. This output goes into
	// install logs and support tickets.
	return nil
}

// detectCapabilities reports what this host can serve.
//
// The recorded RDP capability depends on a usable capture stack, and
// is never inferred from the operating system family. What is
// checked here is that a capture stack is registered for this platform — deliberately
// not that one can start right now.
//
// Starting a stack during enrollment would be a stronger check and a worse one:
// enrollment runs from the installer in session 0, which has no desktop, so Desktop
// Duplication would fail and the host would be recorded as not RDP-capable when it is
// perfectly capable. Actual usability is confirmed per session and reported through
// RDP_STATUS's capability fields.
//
// `files` is always present: the file manager needs no display, only a signed-in user, and it
// tells the backend this agent answers file channels (an older Windows agent does not).
// `metrics` likewise needs nothing but the system counters; it lets the Monitor page tell an
// agent that reports resource use from an older one that never will.
func detectCapabilities() []string {
	if len(preferredStacks()) == 0 {
		return []string{enroll.CapabilityFiles, enroll.CapabilityMetrics}
	}
	return []string{enroll.CapabilityRDP, enroll.CapabilityFiles, enroll.CapabilityMetrics}
}

func newLogger(cfg *config.Config) *slog.Logger {
	level := slog.LevelInfo
	if os.Getenv("WARNHACK_LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	// JSON to stdout AND the configured log file. Under the SCM stdout is discarded, and
	// a helper launched via CreateProcessAsUser inherits that — the file is the durable
	// record, while the foreground keeps printing to the console.
	writers := []io.Writer{os.Stdout}
	if cfg.LogPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.LogPath), 0o700); err == nil {
			if f, err := os.OpenFile(cfg.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				writers = append(writers, f)
			} else {
				fmt.Fprintf(os.Stderr, "cannot open agent log %s: %v\n", cfg.LogPath, err)
			}
		} else {
			fmt.Fprintf(os.Stderr, "cannot create log dir %s: %v\n", filepath.Dir(cfg.LogPath), err)
		}
	}
	return slog.New(slog.NewJSONHandler(io.MultiWriter(writers...), &slog.HandlerOptions{Level: level}))
}

func warnUnprotected(cfg *config.Config) {
	if err := protectFolder(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %s is not fully restricted to administrators:\n%v\n", cfg.BaseDir, err)
	}
}

func installService(agentCfg *config.Config) error {
	warnUnprotected(agentCfg)

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate this executable: %w", err)
	}
	// Resolve symlinks so the SCM records a stable path rather than one that may move.
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}

	cfg := service.DefaultConfig(exe)
	if err := service.Install(cfg); err != nil {
		if errors.Is(err, service.ErrAlreadyInstalled) {
			return fmt.Errorf("service %q is already installed; run --uninstall first", cfg.Name)
		}
		return err
	}
	fmt.Printf("installed service %q\n", cfg.Name)
	fmt.Printf("  binary:  %s\n", exe)
	fmt.Printf("  start:   automatic\n")
	fmt.Printf("  restart: %s after an unrequested stop\n", service.RestartDelay)
	return nil
}

func uninstallService() error {
	if err := service.Uninstall(service.Name); err != nil {
		if errors.Is(err, service.ErrNotInstalled) {
			fmt.Printf("service %q is not installed\n", service.Name)
			return nil
		}
		return err
	}
	fmt.Printf("removed service %q\n", service.Name)
	return nil
}

func printStatus(cfg *config.Config, info platform.Info) {
	minSec, maxSec := config.HeartbeatWindow()
	fmt.Printf("version:     %s\n", buildinfo.Version)
	fmt.Printf("platform:    %s build %s (%s)\n", info.Version, info.Build, info.Arch)
	fmt.Printf("gateway:     %s\n", cfg.GatewayURL)
	fmt.Printf("registered:  %t\n", cfg.IsRegistered())
	if cfg.IsRegistered() {
		fmt.Printf("agent id:    %s\n", cfg.AgentID)
	}
	// Whether offers can be verified decides whether this host can serve a desktop at
	// all, and its absence is otherwise invisible — the agent connects and heartbeats
	// perfectly while refusing every session.
	fmt.Printf("can verify:  %t\n", cfg.CanVerifyGateway())
	if !cfg.CanVerifyGateway() {
		fmt.Printf("             no command signing key: desktop sessions will be refused\n")
	}
	fmt.Printf("capture:     %v\n", stackNames())
	fmt.Printf("config:      %s\n", cfg.ConfigPath)
	fmt.Printf("heartbeat:   %ds (permitted window %d-%ds)\n", config.HeartbeatIntervalSec, minSec, maxSec)
	// Neither the agent token nor the signing key is printed. --status is the command
	// an operator pastes into a support ticket.
}
