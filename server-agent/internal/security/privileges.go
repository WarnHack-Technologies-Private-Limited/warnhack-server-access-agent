// The agent has to run as root, see EnforcePrivileges.

package security

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// EnforcePrivileges refuses to run as anybody but root, which the agent needs to
// open login shells for other users, as sshd does. Shells, commands and file
// operations have the rights of RUN_AS_USER; if that is empty, those of root.
func EnforcePrivileges(runAsUser string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf(
			"SECURITY: agent must run as root (UID 0) to spawn login shells. " +
				"Use: sudo systemctl start warnhack-server-agent",
		)
	}

	effectiveUser := runAsUser
	if effectiveUser == "" {
		effectiveUser = os.Getenv("RUN_AS_USER")
	}
	if effectiveUser == "" {
		effectiveUser = "root"
	}

	slog.Info("Running as root. Shells, commands and files use the rights of this user",
		"runAsUser", effectiveUser,
	)
	return nil
}

// ShutdownHandler returns a channel that receives a signal when
// SIGINT or SIGTERM is received. Use this for graceful shutdown.
func ShutdownHandler() <-chan os.Signal {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	return sigCh
}

// LogSecurityContext logs the current security context for audit.
func LogSecurityContext() {
	slog.Info("Security context",
		"uid", os.Getuid(),
		"gid", os.Getgid(),
		"euid", os.Geteuid(),
		"pid", os.Getpid(),
		"ppid", os.Getppid(),
	)
}
