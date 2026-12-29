// Package updater provides auto-update for the local agent.
// Checks terminalapi.warnhack.com/download/version for new versions,
// downloads the binary, replaces itself, and restarts.
//
// SECURITY: the program and its checksum come from the same server. What counts
// is the signature of the checksum list (internal/relsig): without a good one
// nothing is installed, by no way through this package.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/relsig"
)

// Version is set at build time via -ldflags.
var Version = "dev"

var releaseVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)

// IsRelease tells a published version from somebody's own build, such as "dev" or
// "0.0.0-dev". Those never update themselves: that would replace the program its
// builder wanted to run.
func IsRelease(version string) bool { return releaseVersion.MatchString(version) }

// Variables for the tests.
var (
	downloadURL       = "https://terminalapi.warnhack.com/download"
	releaseKeys       = relsig.Keys
	restart           = restartSelf
	currentExecutable = resolvedExecutable
)

type versionInfo struct {
	Version string `json:"version"`
	// Urgent releases do not wait for terminals beyond the short warning.
	Urgent bool `json:"urgent"`
}

func resolvedExecutable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// available returns the release this agent should install, or an empty one.
func available() (versionInfo, error) {
	var none versionInfo
	if !IsRelease(Version) {
		return none, nil
	}
	// Prevent update loops: if we just updated, wait before checking again
	if recentlyUpdated() {
		slog.Debug("Recently updated, skipping check to prevent loop")
		return none, nil
	}
	return newer()
}

// newer returns the served release if it is newer than this program and signed.
// The signature is checked again at the installation; here it keeps open
// terminals from being warned of an update that will not come.
func newer() (versionInfo, error) {
	var none versionInfo
	body, err := get(downloadURL+"/version", 15*time.Second)
	if err != nil {
		return none, err
	}
	defer body.Close()
	var info versionInfo
	if err := json.NewDecoder(body).Decode(&info); err != nil {
		return none, err
	}
	info.Version = strings.TrimPrefix(info.Version, "v")
	if info.Version == "unknown" || !isNewer(info.Version, strings.TrimPrefix(Version, "v")) {
		return none, nil
	}
	if _, err := signedChecksum(info.Version, binaryName()); err != nil {
		slog.Error("An update is not installed, because it is not from WarnHack or not complete", "version", info.Version, "error", err)
		return none, err
	}
	return info, nil
}

func binaryName() string {
	name := fmt.Sprintf("warnhack-local-agent-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// Install is an update a person asks for on the command line. It does not wait.
// The version is empty if there is nothing newer.
func Install() (version, path string, err error) {
	if !IsRelease(Version) {
		return "", "", fmt.Errorf("this is a build of your own (version %s), which is never replaced", Version)
	}
	release, err := newer()
	if err != nil || release.Version == "" {
		return "", "", err
	}
	if path, err = currentExecutable(); err != nil {
		return "", "", err
	}
	return release.Version, path, downloadAndReplace(path, binaryName(), release.Version, func() error { return nil })
}

// apply downloads and installs a release and restarts the agent. Unless forced
// it gives up with errBusy when a terminal was opened in the meantime.
func apply(release versionInfo, force bool, host Host) error {
	execPath, err := currentExecutable()
	if err != nil {
		return err
	}
	slog.Info("Downloading update", "current", Version, "latest", release.Version)
	ready := func() error {
		if !force && host.busy() {
			return errBusy
		}
		return nil
	}
	if err := downloadAndReplace(execPath, binaryName(), release.Version, ready); err != nil {
		return err
	}
	slog.Info("Update applied, restarting...", "from", Version, "to", release.Version)
	host.warn("The WarnHack local agent is restarting now to install an update.")
	time.Sleep(200 * time.Millisecond) // let the message reach the browser
	markUpdated()
	restart()
	return nil
}

// downloadAndReplace installs a verified download in one step, so that a failed
// download or a full disk leaves the installed binary alone. ready is asked last.
func downloadAndReplace(execPath, binaryName, version string, ready func() error) error {
	want, err := signedChecksum(version, binaryName)
	if err != nil {
		return err
	}
	// Next to the binary, so that it can be renamed into place.
	// Windows starts only files that end in .exe.
	tmp, err := os.CreateTemp(filepath.Dir(execPath), ".warnhack-local-agent-update-*"+filepath.Ext(binaryName))
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	body, err := get(downloadURL+"/"+binaryName, 5*time.Minute)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer body.Close()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, hash), body); err != nil {
		return fmt.Errorf("write binary: %w", err)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch for %s: got %s, signed %s", binaryName, got, want)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("write binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write binary: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0755); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	if err := checkRuns(tmp.Name(), version); err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		// A running program can be renamed there, but not replaced.
		old := execPath + ".bak"
		os.Remove(old)
		if err := os.Rename(execPath, old); err != nil {
			return fmt.Errorf("replace binary: %w", err)
		}
		if err := os.Rename(tmp.Name(), execPath); err != nil {
			_ = os.Rename(old, execPath)
			return fmt.Errorf("replace binary: %w", err)
		}
		return nil
	}
	if err := os.Rename(tmp.Name(), execPath); err != nil {
		return fmt.Errorf("replace binary: %w", err)
	}
	return nil
}

// checkRuns starts the downloaded binary once, so that one built for another
// platform, or not matching the announced version, is never installed.
func checkRuns(path, version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if errors.Is(err, fs.ErrPermission) {
		return nil // a noexec filesystem; the signed list says which version it is
	}
	if err != nil {
		return fmt.Errorf("the downloaded binary does not run: %w", err)
	}
	if !slices.Contains(strings.Fields(string(out)), version) {
		return fmt.Errorf("the downloaded binary is not version %s: %q", version, strings.TrimSpace(string(out)))
	}
	return nil
}

// signedChecksum returns the checksum of a program from the list of a release.
// The list has to be signed, and for exactly this version: otherwise the server
// could announce a new version and hand out an old one.
func signedChecksum(version, binaryName string) (string, error) {
	list, err := getSmall(relsig.ListName)
	if err != nil {
		return "", err
	}
	signature, err := getSmall(relsig.SignatureName)
	if err != nil {
		return "", err
	}
	release, err := relsig.Verify(list, signature, releaseKeys)
	if err != nil {
		return "", fmt.Errorf("%s: %w", relsig.ListName, err)
	}
	if release.Version != version {
		return "", fmt.Errorf("version %s was announced, but %s is signed", version, release.Version)
	}
	sum, ok := release.Files[binaryName]
	if !ok {
		return "", fmt.Errorf("no signed checksum for %s", binaryName)
	}
	return sum, nil
}

func getSmall(name string) ([]byte, error) {
	body, err := get(downloadURL+"/"+name, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return raw, nil
}

func get(url string, timeout time.Duration) (io.ReadCloser, error) {
	resp, err := (&http.Client{Timeout: timeout}).Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// RestartRunning restarts the agent after Install, if a service manager runs it.
func RestartRunning() error {
	switch runtime.GOOS {
	case "linux":
		if err := exec.Command("systemctl", "--user", "is-active", "--quiet", "warnhack-local-agent").Run(); err != nil {
			return errors.New("it does not run as a service of this user")
		}
		return exec.Command("systemctl", "--user", "restart", "warnhack-local-agent").Run()
	case "darwin":
		return exec.Command("launchctl", "kickstart", "-k", fmt.Sprintf("gui/%d/com.warnhack.local-agent", os.Getuid())).Run()
	}
	return errors.New("there is no service on this system")
}

func restartSelf() {
	switch runtime.GOOS {
	case "linux":
		// Try systemd user service
		if err := exec.Command("systemctl", "--user", "restart", "warnhack-local-agent").Run(); err == nil {
			return
		}
	case "darwin":
		// Use modern launchctl kickstart for macOS (bootout/bootstrap is for system domain).
		// kickstart -k forces a restart of the service cleanly.
		uid := fmt.Sprintf("gui/%d", os.Getuid())
		svcTarget := uid + "/com.warnhack.local-agent"
		if err := exec.Command("launchctl", "kickstart", "-k", svcTarget).Run(); err == nil {
			return
		}
		// Fallback: legacy unload/load for older macOS
		home, _ := os.UserHomeDir()
		plist := filepath.Join(home, "Library", "LaunchAgents", "com.warnhack.local-agent.plist")
		_ = exec.Command("launchctl", "unload", plist).Run()
		time.Sleep(1 * time.Second) // Give launchd time to fully unload before reloading
		_ = exec.Command("launchctl", "load", plist).Run()
		return
	}
	// Fallback: signal self (KeepAlive/Restart=always will bring us back)
	p, err := os.FindProcess(os.Getpid())
	if err == nil {
		p.Signal(os.Interrupt)
	}
}

// StartPeriodicCheck looks for updates every hour and installs them once no
// terminal is open (see defer.go). The first check is delayed 5 minutes to let
// the agent fully stabilize, especially on macOS where launchd may throttle
// rapid restarts.
//
// With automatic off it only writes to the log that there is one.
func StartPeriodicCheck(automatic bool, host Host) {
	s := &scheduler{
		interval: time.Hour,
		busy:     host.busy,
		warn:     host.warn,
		// Wall clock: the monotonic one stops while a laptop sleeps.
		now:   func() time.Time { return time.Now().Round(0) },
		check: available,
		apply: func(r versionInfo, force bool) error { return apply(r, force, host) },
	}
	if runtime.GOOS == "windows" {
		automatic = false // it cannot restart itself there
	}
	if !automatic {
		slog.Info("Updates are not installed automatically. To install one: warnhack-local-agent --update")
		s.check = announce(s.check)
	}
	go func() {
		time.Sleep(5 * time.Minute)
		for {
			time.Sleep(s.step())
		}
	}()
}

// isNewer returns true if version a is strictly newer than version b.
// Compares semver-style "major.minor.patch" numerically.
func isNewer(a, b string) bool {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")

	for i := 0; i < 3; i++ {
		var av, bv int
		if i < len(aParts) {
			fmt.Sscanf(aParts[i], "%d", &av)
		}
		if i < len(bParts) {
			fmt.Sscanf(bParts[i], "%d", &bv)
		}
		if av > bv {
			return true
		}
		if av < bv {
			return false
		}
	}
	return false // equal
}

// lastUpdateFile is not in /tmp: any other user could create it there, and the
// agent would never update.
var lastUpdateFile = markerPath()

func markerPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".warnhack", "local-agent", "last-update")
}

// recentlyUpdated checks if an update happened in the last 10 minutes
func recentlyUpdated() bool {
	info, err := os.Stat(lastUpdateFile)
	if err != nil {
		return false
	}
	return time.Since(info.ModTime()) < 10*time.Minute
}

// markUpdated creates a marker file to prevent update loops
func markUpdated() {
	_ = os.MkdirAll(filepath.Dir(lastUpdateFile), 0700)
	os.WriteFile(lastUpdateFile, []byte(time.Now().Format(time.RFC3339)), 0644)
}
