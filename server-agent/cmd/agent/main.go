// WarnHack Server Agent — main entry point.
//
// Usage:
//
//	warnhack-agent                    # Run the agent (must be registered)
//	warnhack-agent --register         # Register with gateway
//	warnhack-agent --version          # Show version
//	warnhack-agent --status           # Show agent status
//	warnhack-agent --update           # Install a newer version now
//	warnhack-agent --verify <file>    # Check that a downloaded program is from WarnHack
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/auth"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/direct"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/metrics"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/relsig"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/runtimedir"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/security"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/updater"
	"golang.org/x/sys/unix"
)

// pidFile is where the running agent leaves its process number.
const pidFile = "/var/run/warnhack-server-agent.pid"

// acquirePIDLock ensures only one instance runs at a time.
// Returns a cleanup func to remove the PID file on exit.
func acquirePIDLock() func() {
	if pid := runningAgent(); pid > 0 {
		slog.Error("Another instance is already running", "pid", pid)
		os.Exit(1)
	}

	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0644); err != nil {
		slog.Warn("Could not write PID file", "error", err)
	}

	return func() { os.Remove(pidFile) }
}

// runningAgent returns the PID of the running agent, or 0.
func runningAgent() int {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	if pid > 0 && isAgentProcess(pid) {
		return pid
	}
	return 0
}

// useEnvironmentOf takes over the environment of the running agent: its settings
// may come from the service file, which a shell knows nothing of.
func useEnvironmentOf(pid int) {
	environ, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	for _, v := range strings.Split(string(environ), "\x00") {
		if name, value, ok := strings.Cut(v, "="); ok {
			os.Setenv(name, value)
		}
	}
}

// printStatus shows what the running agent uses, without touching it.
func printStatus(w io.Writer) error {
	pid := runningAgent()
	if pid > 0 {
		useEnvironmentOf(pid)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfg.ConfigPath); errors.Is(err, fs.ErrPermission) || err == nil && unix.Access(cfg.ConfigPath, unix.R_OK) != nil {
		return errors.New("the settings can only be read by root: sudo warnhack-server-agent --status")
	}
	if !cfg.IsRegistered() {
		fmt.Fprintln(w, "Agent is NOT registered. Run: warnhack-server-agent --register")
		return nil
	}
	fmt.Fprintf(w, "Agent ID:    %s\n", cfg.AgentID)
	fmt.Fprintf(w, "Name:        %s\n", cfg.AgentName)
	fmt.Fprintf(w, "Version:     %s\n", updater.Version)
	if pid > 0 {
		fmt.Fprintf(w, "Running:     yes, process %d\n", pid)
	} else {
		fmt.Fprintf(w, "Running:     no\n")
	}
	fmt.Fprintln(w, "Settings:")
	for _, s := range cfg.Settings() {
		if s.Value == "" {
			s.Value = "-"
		}
		fmt.Fprintf(w, "  %-25s %s (%s)\n", s.Name, s.Value, s.Origin)
	}
	if dirs := os.Getenv("FILE_ALLOWED_DIRS"); dirs != "" {
		fmt.Fprintf(w, "  %-25s %s (environment)\n", "FILE_ALLOWED_DIRS", dirs)
	}
	return nil
}

// isAgentProcess reports whether pid is a running agent. A live PID alone proves
// nothing: after a crash or reboot the number may belong to another program, and
// the agent then refused to start until somebody deleted the file.
func isAgentProcess(pid int) bool {
	if pid == os.Getpid() {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return true // cannot tell, so assume it is
	}
	arg0, _, _ := strings.Cut(string(raw), "\x00")
	return strings.Contains(filepath.Base(arg0), "warnhack")
}

// update installs a newer version by hand. It works the same whether automatic
// updates are on or off.
func update(w io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("this needs root: sudo warnhack-server-agent --update")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	version, path, err := updater.Install(cfg.UpdateCheckURL)
	if err != nil {
		return err
	}
	if version == "" {
		fmt.Fprintf(w, "Version %s is the newest\n", updater.Version)
		return nil
	}
	fmt.Fprintf(w, "Version %s is installed as %s, instead of %s.\n", version, path, updater.Version)
	if pid := runningAgent(); pid > 0 {
		useEnvironmentOf(pid)
		if cfg, err := config.Load(); err == nil && cfg.KeepTerminals && askToContinue(pid, path) {
			fmt.Fprintln(w, "The agent goes on with the new version. Terminals stay open")
			return nil
		}
	}
	fmt.Fprintln(w, "The agent restarts now, which closes terminals opened through WarnHack")
	if err := updater.RestartRunning(); err != nil {
		return fmt.Errorf("the new version is installed, but the agent did not restart: %w", err)
	}
	return nil
}

func main() {
	// ─── CLI Flags ──────────────────────────────────────────
	doRegister := flag.Bool("register", false, "Register this agent with the gateway")
	showVersion := flag.Bool("version", false, "Show agent version")
	showStatus := flag.Bool("status", false, "Show agent status")
	doUninstall := flag.Bool("uninstall", false, "Uninstall agent: deregister, stop service, remove all files")
	doUpdate := flag.Bool("update", false, "Install a newer version now, if there is one, and restart the agent")
	verify := flag.String("verify", "", "Check that a downloaded `file` is from WarnHack. Needs checksums.txt and checksums.txt.minisig next to it")
	flag.Parse()

	if *showVersion {
		fmt.Printf("warnhack-agent %s (%s/%s)\n", updater.Version, runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	}

	if *verify != "" {
		release, err := relsig.VerifyFile(*verify, relsig.Keys)
		if err != nil {
			fmt.Fprintln(os.Stderr, "NOT verified:", err)
			os.Exit(1)
		}
		fmt.Printf("Good: %s is from WarnHack, version %s\n", *verify, release.Version)
		os.Exit(0)
	}

	if *doUpdate {
		if err := update(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Not updated:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// ─── Uninstall mode ─────────────────────────────────────
	if *doUninstall {
		uninstallAgent()
		os.Exit(0)
	}

	// ─── Status mode ────────────────────────────────────────
	if *showStatus {
		if err := printStatus(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// ─── Logging ────────────────────────────────────────────
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	var handed *pty.Handover
	if !*doRegister {
		handed = received()
		// ─── PID lock — prevent multiple instances ───────────────
		// Not for registering: a running agent keeps working meanwhile, and starts
		// to use the new registration when it is restarted.
		releasePID := acquirePIDLock()
		defer releasePID()
		if handed != nil {
			runtimedir.Clean(handed.Files()...)
		} else {
			runtimedir.Clean()
		}

		// Before anything that can fail, so a new version that cannot even load
		// its config is rolled back as well.
		updater.CheckTrial()
	}

	slog.Info("WarnHack Server Agent starting",
		"version", updater.Version,
		"pid", os.Getpid(),
	)

	// ─── Security check ─────────────────────────────────────
	security.LogSecurityContext()

	// ─── Load config ────────────────────────────────────────
	cfg, err := config.Load()
	if err != nil {
		slog.Error("Failed to load config", "error", err)
		os.Exit(1)
	}

	if err := cfg.Validate(); err != nil {
		slog.Error("Invalid config", "error", err)
		os.Exit(1)
	}

	// ─── Privilege enforcement (after config load so runAsUser is available) ──
	if err := security.EnforcePrivileges(cfg.RunAsUser); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}

	// ─── Registration mode ──────────────────────────────────
	if *doRegister {
		slog.Info("Running in registration mode")
		if err := auth.Register(cfg); err != nil {
			slog.Error("Registration failed", "error", err)
			os.Exit(1)
		}
		slog.Info("Registration complete. Run again without --register to start the agent.")
		os.Exit(0)
	}

	// ─── Check registration ─────────────────────────────────
	if !cfg.IsRegistered() {
		slog.Error("Agent is not registered. Run: warnhack-agent --register")
		os.Exit(1)
	}

	// ─── Start metrics collector ────────────────────────────
	metricsCollector := metrics.NewCollector()
	metricsProvider := func() []byte {
		return metricsCollector.Collect()
	}

	// ─── Create PTY spawner ─────────────────────────────────
	var connector *tunnel.Connector

	spawner := pty.NewSpawner(
		cfg.DefaultShell,
		cfg.MaxChannels,
		cfg.RunAsUser,
		// onData: send PTY output to gateway
		func(channelID uint32, data []byte) {
			if connector != nil {
				// A program that keeps printing while the tunnel is down wrote
				// thousands of lines per second to the log, enough to fill a disk
				// before the next rotation. The connector reports the outage once.
				if err := connector.SendData(channelID, data); err != nil && !errors.Is(err, tunnel.ErrNotConnected) {
					slog.Error("Failed to send data", "channelId", channelID, "error", err)
				}
			}
		},
		// onClose: notify gateway that PTY process exited
		func(channelID uint32) {
			if connector != nil {
				if err := connector.SendClose(channelID); err != nil && !errors.Is(err, tunnel.ErrNotConnected) {
					slog.Error("Failed to send close", "channelId", channelID, "error", err)
				}
			}
		},
	)

	spawner.SetMaxPerUser(cfg.UserLimit())
	if cfg.MaxPerUser <= 0 {
		slog.Warn("MAX_PER_USER must be 1 or more, using the default", "limit", cfg.UserLimit())
	}
	for _, s := range cfg.Settings() {
		if s.Origin == "saved" {
			slog.Info("A setting is in effect that the agent saved earlier. To change it, set the variable to another value",
				"setting", s.Name, "value", s.Value)
		}
	}

	// ─── Create tunnel connector ────────────────────────────
	connector = tunnel.NewConnector(cfg, spawner, metricsProvider)

	// ─── Command audit ────────────────────────────
	// Deliver shell-hook command records over the gateway control tunnel.
	spawner.SetCommandCallback(func(channelID uint32, payload []byte) {
		if connector != nil {
			if err := connector.SendCommandEvent(channelID, payload); err != nil {
				slog.Debug("Failed to send command event", "channelId", channelID, "error", err)
			}
		}
	})

	if handed != nil {
		spawner.TakeOver(handed)
		if err := connector.TakeChannels(handed.Auth, spawner.IsChannelAlive); err != nil {
			// SECURITY: rather no terminals than terminals that take unsigned commands.
			slog.Error("The rights of the open terminals are not readable, closing them", "error", err)
			spawner.CloseAll()
		}
	}

	// ─── Start direct listener ────────────────────
	// The direct listener can be started/stopped dynamically via DIRECT_CONTROL
	// frames from the gateway when the org-level toggle changes.
	var directListener *direct.Listener
	var directMu sync.Mutex

	startDirectListener := func(port int) {
		directMu.Lock()
		defer directMu.Unlock()

		if directListener != nil {
			// Already running
			return
		}

		if port <= 0 {
			port = cfg.DirectListenerPort
		}
		cfg.DirectListenerPort = port

		dl := direct.NewListener(cfg, spawner)
		actualPort, certFP, err := dl.Start()
		if err != nil {
			slog.Error("Failed to start direct listener", "error", err)
			return
		}

		directListener = dl
		connector.SetDirectListenerInfo(actualPort, certFP)
		connector.SetDirectOfferHandler(func(sessionID, directToken string, connectTimeoutMs int, policy *pty.CommandPolicy) {
			ttl := connectTimeoutMs / 1000
			if ttl < 30 {
				ttl = 30
			}
			directMu.Lock()
			dl := directListener
			directMu.Unlock()
			if dl != nil {
				dl.AddPendingSession(sessionID, directToken, ttl, policy)
			}
		})

		slog.Info("Direct listener started dynamically", "port", actualPort)
	}

	stopDirectListener := func() {
		directMu.Lock()
		defer directMu.Unlock()

		if directListener == nil {
			return
		}

		directListener.Stop()
		directListener = nil
		connector.SetDirectListenerInfo(0, "")
		connector.SetDirectOfferHandler(nil)

		slog.Info("Direct listener stopped dynamically")
	}

	// Wire up DIRECT_CONTROL handler for runtime enable/disable from gateway
	connector.SetDirectControlHandler(func(enabled bool, port int) {
		if enabled {
			startDirectListener(port)
		} else {
			stopDirectListener()
		}
	})

	// Start direct listener at boot if locally configured (backward compat)
	if cfg.DirectListenerEnabled {
		startDirectListener(cfg.DirectListenerPort)
	}

	go rotateLogLoop(cfg.LogPath)

	// ─── Start auto-update checker ──────────────────────────
	updateHost := updater.Host{
		Busy: func() bool { return spawner.ActiveCount() > 0 || connector.Busy() },
		Warn: spawner.Notify,

		KeepTerminals: cfg.KeepTerminals,
		Continue:      func(path string) error { return continueAs(path, spawner, connector) },
		BusyInPlace:   func() bool { return spawner.LocalCount() > 0 || connector.Busy() },
		WarnLocal:     spawner.NotifyLocal,
	}
	connector.SetUpdateHost(updateHost)
	if cfg.KeepTerminals {
		go continueWhenAsked(updateHost)
	}
	updater.StartPeriodicCheck(cfg.UpdateCheckURL, cfg.UpdateIntervalHours, cfg.AutoUpdate, updateHost)

	// ─── Graceful shutdown ──────────────────────────────────
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := security.ShutdownHandler()
	go func() {
		sig := <-sigCh
		slog.Info("Received shutdown signal", "signal", sig)
		os.Remove(pidFile) // Remove PID file early so restart isn't blocked
		directMu.Lock()
		if directListener != nil {
			directListener.Stop()
		}
		directMu.Unlock()
		spawner.CloseAll()
		cancel()
	}()

	// ─── Run ────────────────────────────────────────────────
	slog.Info("Agent running",
		"agentId", cfg.AgentID,
		"gateway", cfg.GatewayURL,
		"shell", cfg.DefaultShell,
		"maxChannels", cfg.MaxChannels,
		"metricsInterval", fmt.Sprintf("%ds", cfg.MetricsIntervalSec),
		"directListenerEnabled", cfg.DirectListenerEnabled,
	)

	if err := connector.Run(ctx); err != nil {
		if ctx.Err() != nil {
			slog.Info("Agent stopped gracefully")
		} else {
			slog.Error("Agent stopped with error", "error", err)
			os.Exit(1)
		}
	}
}

// removePaths is everything the installer and the agent create.
var removePaths = []string{
	"/usr/local/bin/warnhack-server-agent",
	"/usr/local/bin/warnhack-server-agent.bak",
	"/usr/local/bin/warnhack-server-agent.trial",
	"/etc/systemd/system/warnhack-server-agent.service",
	"/etc/warnhack/server-agent",
	config.KeyPath,
	"/var/log/warnhack/server-agent",
	runtimedir.Standard,
}

// uninstallAgent performs a complete cleanup:
// 1. Calls gateway API to deregister (self-revoke)
// 2. Stops and disables the systemd service
// 3. Removes binary, config, certs, logs, and systemd unit
func uninstallAgent() {
	fmt.Println("🗑  WarnHack Server Agent — Uninstall")
	fmt.Println()

	// Check root
	if os.Geteuid() != 0 {
		fmt.Println("❌ Must run as root: sudo warnhack-server-agent --uninstall")
		os.Exit(1)
	}

	// Load config to get agent credentials for deregistration
	cfg, err := config.Load()
	if err != nil {
		fmt.Printf("⚠  Could not load config (continuing cleanup): %v\n", err)
	}

	// Step 1: Deregister with gateway
	if cfg != nil && cfg.AgentID != "" && cfg.AgentToken != "" {
		fmt.Printf("📡 Deregistering agent %s from gateway...\n", cfg.AgentID)
		if err := deregisterFromGateway(cfg); err != nil {
			fmt.Printf("⚠  Deregistration failed (continuing cleanup): %v\n", err)
		} else {
			fmt.Println("✅ Agent deregistered from gateway")
		}
	}

	// Step 2: Stop and disable systemd service
	fmt.Println("🛑 Stopping systemd service...")
	exec("systemctl", "stop", "warnhack-server-agent")
	exec("systemctl", "disable", "warnhack-server-agent")

	// Step 3: Remove files
	for _, p := range removePaths {
		fmt.Printf("🧹 Removing %s\n", p)
		os.RemoveAll(p)
	}

	// Clean up parent dirs if empty
	os.Remove("/etc/warnhack")
	os.Remove("/var/log/warnhack")

	// Step 4: Reload systemd
	exec("systemctl", "daemon-reload")

	fmt.Println()
	fmt.Println("✅ WarnHack Server Agent completely uninstalled")
}

// deregisterFromGateway calls the gateway's self-deregister endpoint.
func deregisterFromGateway(cfg *config.Config) error {
	url := cfg.GatewayURL + "/api/agent/self-deregister"

	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.AgentToken)
	req.Header.Set("X-Agent-ID", cfg.AgentID)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("gateway returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// exec runs a command silently, ignoring errors (best-effort cleanup).
func exec(name string, args ...string) {
	cmd := osexec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()
}
