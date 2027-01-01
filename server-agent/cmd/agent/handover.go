package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/updater"
)

// handoverVar tells a new version which descriptor holds what the one before
// left (internal/pty/handover.go).
const handoverVar = "WARNHACK_HANDOVER"

// received is what the version before left, or nil after an ordinary start.
func received() *pty.Handover {
	value := os.Getenv(handoverVar)
	if value == "" {
		return nil
	}
	// No shell shall inherit it.
	os.Unsetenv(handoverVar)
	fd, err := strconv.Atoi(value)
	if err != nil || fd < 3 {
		return nil
	}
	h, err := pty.Unpack(fd)
	if err != nil {
		slog.Error("The terminals of the version before are lost", "error", err)
		return nil
	}
	h.ReapStrangers()
	return h
}

// continueAs replaces this program with the one at path, in the same process.
func continueAs(path string, spawner *pty.Spawner, connector *tunnel.Connector) error {
	h, err := spawner.HandOver()
	if err != nil {
		return err
	}
	h.From = updater.Version
	if h.Auth, err = connector.Channels(); err != nil {
		return err
	}
	connector.Hold()
	fd, err := h.Pack()
	if err != nil {
		return err
	}
	env := []string{handoverVar + "=" + strconv.Itoa(fd)}
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, handoverVar+"=") {
			env = append(env, v)
		}
	}
	return syscall.Exec(path, os.Args, env)
}

// askToContinue tells the running agent that the program at path was replaced,
// and waits until it runs the new one. An agent that does not know the signal
// ends, and systemd starts the new version.
func askToContinue(pid int, path string) bool {
	if syscall.Kill(pid, syscall.SIGUSR2) != nil {
		return false
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		// The old program shows as "path (deleted)".
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && exe == path {
			return true
		}
	}
	return false
}

func continueWhenAsked(host updater.Host) {
	asked := make(chan os.Signal, 1)
	signal.Notify(asked, syscall.SIGUSR2)
	for range asked {
		updater.GoOn(host)
	}
}
