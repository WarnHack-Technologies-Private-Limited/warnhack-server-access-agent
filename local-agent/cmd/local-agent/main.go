// WarnHack Local Agent — main entry point.
//
// Runs a localhost WebSocket server (127.0.0.1:7777) that bridges
// browser connections to SSH servers via signed JWT configs.
//
// Usage:
//
//	warnhack-local-agent                # Start (ws:// mode)
//	warnhack-local-agent --tls          # Start with WSS (auto-generated cert)
//	warnhack-local-agent --enroll       # Enroll with gateway (one-time setup)
//	warnhack-local-agent --uninstall    # Deregister and remove all local files
//	warnhack-local-agent --version      # Show version
//	warnhack-local-agent --update       # Install a newer version now
//	warnhack-local-agent --verify FILE  # Check that a downloaded program is from WarnHack
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/auth"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/relsig"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/server"
	tlscert "github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/tls"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/updater"
)

var Version = "dev"

// update installs a newer version by hand. It works the same whether automatic
// updates are on or off.
func update(w io.Writer) error {
	updater.Version = Version
	version, path, err := updater.Install()
	if err != nil {
		return err
	}
	if version == "" {
		fmt.Fprintf(w, "Version %s is the newest\n", Version)
		return nil
	}
	fmt.Fprintf(w, "Version %s is installed as %s, instead of %s\n", version, path, Version)
	if err := updater.RestartRunning(); err != nil {
		fmt.Fprintf(w, "The agent was not restarted: %v. Close it and start it again to use the new version\n", err)
		return nil
	}
	fmt.Fprintln(w, "The agent was restarted")
	return nil
}

func main() {
	useTLS := flag.Bool("tls", false, "Enable WSS with auto-generated self-signed cert")
	showVersion := flag.Bool("version", false, "Show version")
	doEnroll := flag.Bool("enroll", false, "Enroll with gateway using ENROLL_TOKEN env var")
	doUninstall := flag.Bool("uninstall", false, "Deregister from gateway and remove all local files")
	doUpdate := flag.Bool("update", false, "Install a newer version now, if there is one, and restart the agent")
	verify := flag.String("verify", "", "Check that a downloaded `file` is from WarnHack. Needs checksums.txt and checksums.txt.minisig next to it")
	flag.Parse()

	if *showVersion {
		fmt.Printf("warnhack-local-agent %s\n", Version)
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

	if *doUninstall {
		uninstallLocalAgent()
		os.Exit(0)
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	// Set version for updater
	updater.Version = Version

	cfg := config.Load()

	// ─── Enrollment mode ─────────────────────────────────────
	if *doEnroll {
		if err := auth.Enroll(cfg); err != nil {
			slog.Error("Enrollment failed", "error", err)
			os.Exit(1)
		}
		fmt.Println("✓ Local agent enrolled successfully")
		os.Exit(0)
	}

	if *useTLS {
		cfg.UseTLS = true
	}

	// Require enrollment (or legacy env var)
	if cfg.SigningSecret == "" {
		if cfg.IsEnrolled() {
			// This shouldn't happen — IsEnrolled checks SigningSecret
			slog.Error("Agent enrolled but signing secret missing")
		} else {
			slog.Error("Agent not enrolled. Run: warnhack-local-agent --enroll")
			fmt.Println("\n  ⚠ Agent not enrolled.")
			fmt.Println("  Get your install command from: https://terminal.warnhack.com/settings → Install")
			fmt.Println("  Or run: ENROLL_TOKEN=<token> warnhack-local-agent --enroll")
		}
		os.Exit(1)
	}

	// Create WebSocket server
	srv := server.New(cfg)
	addr := fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.Port)

	httpServer := &http.Server{
		Addr:    addr,
		Handler: srv.Handler(),
	}

	// Setup TLS if enabled
	if cfg.UseTLS {
		tlsCfg, err := tlscert.LoadOrGenerate(cfg.CertPath, cfg.KeyPath)
		if err != nil {
			slog.Error("TLS setup failed", "error", err)
			os.Exit(1)
		}
		httpServer.TLSConfig = tlsCfg
	}

	// Graceful shutdown
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		slog.Info("Shutting down...")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpServer.Shutdown(ctx)
	}()

	// Start listening
	protocol := "ws"
	if cfg.UseTLS {
		protocol = "wss"
	}

	slog.Info("WarnHack Local Agent starting",
		"version", Version,
		"address", addr,
		"protocol", protocol,
		"agentId", cfg.AgentID,
	)

	fmt.Printf("\n  ⚡ Local Agent ready at %s://%s\n\n", protocol, addr)

	// Start auto-update checker (checks every hour)
	updater.StartPeriodicCheck(cfg.AutoUpdate, updater.Host{Busy: srv.Busy, Warn: srv.Notify})

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Error("Failed to bind", "addr", addr, "error", err)
		os.Exit(1)
	}

	if cfg.UseTLS {
		listener = tls.NewListener(listener, httpServer.TLSConfig)
	}

	if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
		slog.Error("Server error", "error", err)
		os.Exit(1)
	}

	slog.Info("Local agent stopped")
}

// uninstallLocalAgent performs a complete cleanup:
// 1. Calls gateway API to revoke the local agent
// 2. Stops and removes the auto-start service (systemd/launchd)
// 3. Removes config, certs, logs, and binary
func uninstallLocalAgent() {
	fmt.Println("🗑  WarnHack Local Agent — Uninstall")
	fmt.Println()

	// Don't run as root — local agent is per-user
	if os.Geteuid() == 0 {
		fmt.Println("⚠  Don't run uninstall as root. The local agent is a per-user service.")
		fmt.Println("   Run without sudo: warnhack-local-agent --uninstall")
		os.Exit(1)
	}

	cfg := config.Load()

	// Step 1: Deregister with gateway
	if cfg.AgentID != "" && cfg.SigningSecret != "" {
		fmt.Printf("📡 Revoking agent %s from gateway...\n", cfg.AgentID)
		if err := deregisterLocalAgent(cfg); err != nil {
			fmt.Printf("⚠  Revocation failed (continuing cleanup): %v\n", err)
		} else {
			fmt.Println("✅ Agent revoked from gateway")
		}
	}

	// Step 2: Stop and remove auto-start service
	fmt.Println("🛑 Removing auto-start service...")
	switch runtime.GOOS {
	case "linux":
		run("systemctl", "--user", "stop", "warnhack-local-agent")
		run("systemctl", "--user", "disable", "warnhack-local-agent")
		serviceFile := filepath.Join(os.Getenv("HOME"), ".config/systemd/user/warnhack-local-agent.service")
		os.Remove(serviceFile)
		run("systemctl", "--user", "daemon-reload")
	case "darwin":
		plistPath := filepath.Join(os.Getenv("HOME"), "Library/LaunchAgents/com.warnhack.local-agent.plist")
		uid := fmt.Sprintf("gui/%d", os.Getuid())
		// Try modern bootout first, fallback to legacy unload
		run("launchctl", "bootout", uid+"/com.warnhack.local-agent")
		run("launchctl", "unload", plistPath)
		os.Remove(plistPath)
	}

	// Step 3: Remove files
	home, _ := os.UserHomeDir()
	removePaths := []string{
		filepath.Join(home, ".warnhack/local-agent"),              // config, certs, logs
		filepath.Join(home, ".warnhack/bin/warnhack-local-agent"), // binary
	}

	for _, p := range removePaths {
		fmt.Printf("🧹 Removing %s\n", p)
		os.RemoveAll(p)
	}

	// Clean up parent dir if empty
	binDir := filepath.Join(home, ".warnhack/bin")
	warnhackDir := filepath.Join(home, ".warnhack")
	os.Remove(binDir)      // only succeeds if empty
	os.Remove(warnhackDir) // only succeeds if empty

	fmt.Println()
	fmt.Println("✅ WarnHack Local Agent completely uninstalled")
	fmt.Println()
	fmt.Println("Note: You may want to remove the PATH entry from your shell config:")
	fmt.Println("  ~/.bashrc or ~/.zshrc → remove the line with ~/.warnhack/bin")
}

// deregisterLocalAgent calls the gateway to revoke this local agent.
func deregisterLocalAgent(cfg *config.Config) error {
	url := strings.TrimRight(cfg.GatewayURL, "/") + "/api/agent/local-self-deregister"

	body, _ := json.Marshal(map[string]string{
		"agentId": cfg.AgentID,
	})

	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-ID", cfg.AgentID)
	req.Header.Set("X-Signing-Secret", cfg.SigningSecret)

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

// run executes a command silently, ignoring errors (best-effort cleanup).
func run(name string, args ...string) {
	cmd := osexec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()
}
