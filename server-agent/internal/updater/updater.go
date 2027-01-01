// Package updater provides auto-update for the server agent.
// Checks terminalapi.warnhack.com/download/version for new versions,
// downloads the binary, replaces itself, and restarts via systemd.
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
	"sync"
	"syscall"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/relsig"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/runtimedir"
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
	downloadURL = "https://terminalapi.warnhack.com/download"
	releaseKeys = relsig.Keys
)

type versionInfo struct {
	Version string `json:"version"`
	// Urgent releases do not wait for terminals beyond the short warning.
	Urgent bool `json:"urgent"`
	// KeepTerminals turns on updates that leave terminals open, see Host.
	KeepTerminals bool `json:"keepTerminals"`
}

// restart and currentExecutable are variables for the tests.
var (
	restart           = restartService
	currentExecutable = resolvedExecutable
)

// installing keeps an automatic and a requested update from running at once.
var installing sync.Mutex

// UpdateNow installs a newer version if there is one, without waiting for
// terminals: an administrator asked for it. Open terminals are told.
func UpdateNow(apiURL string, host Host) bool {
	release, err := available(apiURL)
	if err != nil || release.Version == "" {
		slog.Debug("No update to install", "error", err)
		return false
	}
	if err := apply(release, true, host); err != nil {
		slog.Error("Update failed", "error", err)
		return false
	}
	return true
}

// Install is an update a person asks for on the command line. It does not wait,
// and it also tries a version again that was rolled back. The version is empty
// if there is nothing newer.
func Install(apiURL string) (version, path string, err error) {
	if !IsRelease(Version) {
		return "", "", fmt.Errorf("this is a build of your own (version %s), which is never replaced", Version)
	}
	release, err := newer(apiURL)
	if err != nil || release.Version == "" {
		return "", "", err
	}
	if path, err = currentExecutable(); err != nil {
		return "", "", err
	}
	return release.Version, path, fetch(path, release.Version, func() error { return nil })
}

// available returns the release this agent should install, or an empty one.
func available(apiURL string) (versionInfo, error) {
	if !IsRelease(Version) {
		return versionInfo{}, nil
	}
	// Prevent update loops: if we just updated, wait before checking again
	if recentlyUpdated() {
		slog.Debug("Recently updated, skipping check to prevent loop")
		return versionInfo{}, nil
	}
	release, err := newer(apiURL)
	if err != nil || release.Version == "" {
		return versionInfo{}, err
	}
	execPath, err := currentExecutable()
	if err != nil {
		return versionInfo{}, err
	}
	if rejected(execPath, release.Version) {
		slog.Warn("Skipping an update that was rolled back earlier", "version", release.Version)
		return versionInfo{}, nil
	}
	return release, nil
}

// newer returns the served release if it is newer than this program and signed.
// The signature is checked again at the installation; here it keeps open
// terminals from being warned of an update that will not come.
func newer(apiURL string) (versionInfo, error) {
	release, err := latestRelease(apiURL)
	if err != nil {
		return versionInfo{}, err
	}
	// Proper semver comparison — only update if latest > current
	if release.Version == "unknown" || !IsNewer(release.Version, strings.TrimPrefix(Version, "v")) {
		return versionInfo{}, nil
	}
	if _, err := signedChecksum(release.Version, binaryName()); err != nil {
		slog.Error("An update is not installed, because it is not from WarnHack or not complete", "version", release.Version, "error", err)
		return versionInfo{}, err
	}
	return release, nil
}

func binaryName() string {
	return fmt.Sprintf("warnhack-server-agent-%s-%s", runtime.GOOS, runtime.GOARCH)
}

// apply downloads and installs a release and restarts the service. Unless
// forced it gives up with errBusy when work has started in the meantime.
func apply(release versionInfo, force bool, host Host) error {
	installing.Lock()
	defer installing.Unlock()

	execPath, err := currentExecutable()
	if err != nil {
		return err
	}
	inPlace := host.staysOpen(release)
	ready := func() error {
		if !force && (inPlace && host.busyInPlace() || !inPlace && host.busy()) {
			return errBusy
		}
		return nil
	}
	if err := fetch(execPath, release.Version, ready); err != nil {
		return err
	}
	markUpdated()
	if inPlace {
		slog.Info("Update applied, going on as the new version", "from", Version, "to", release.Version)
		host.warnLocal("The WarnHack agent is restarting now to install an update.")
		// Does not return when it works.
		err := host.Continue(execPath)
		slog.Error("Could not go on as the new version, restarting the service instead", "error", err)
	} else {
		slog.Info("Update applied, restarting...", "from", Version, "to", release.Version)
		host.warn("The WarnHack agent is restarting now to install an update.")
	}
	restart()
	return nil
}

// GoOn runs the program that is installed now in place of this one, leaving
// terminals open: somebody ran --update. It only returns when that failed.
func GoOn(host Host) {
	installing.Lock()
	defer installing.Unlock()
	execPath, err := currentExecutable()
	if err == nil {
		execPath = strings.TrimSuffix(execPath, " (deleted)")
		slog.Info("Going on as the installed version", "from", Version)
		host.warnLocal("The WarnHack agent is restarting now to install an update.")
		err = host.Continue(execPath)
	}
	slog.Error("Could not go on as the new version, restarting the service instead", "error", err)
	restart()
}

func fetch(execPath, version string, ready func() error) error {
	slog.Info("Downloading update", "current", Version, "latest", version)
	name := binaryName()
	return downloadAndReplace(execPath, downloadURL+"/"+name, name, version, ready)
}

// downloadAndReplace installs a verified download. ready is asked last, just
// before the installed binary is touched.
func downloadAndReplace(execPath, url, binaryName, version string, ready func() error) error {
	want, err := signedChecksum(version, binaryName)
	if err != nil {
		return err
	}

	// Next to the binary, so that it can be renamed into place in one step.
	tmpFile, err := os.CreateTemp(filepath.Dir(execPath), ".warnhack-agent-update-*")
	if err != nil {
		if tmpFile, err = os.CreateTemp("", "warnhack-agent-update-*"); err != nil {
			return fmt.Errorf("create temp file: %w", err)
		}
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	defer tmpFile.Close()

	body, err := get(url, 120*time.Second)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer body.Close()

	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, hash), body); err != nil {
		return fmt.Errorf("write binary: %w", err)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch for %s: got %s, signed %s", binaryName, got, want)
	}
	if err := tmpFile.Chmod(0755); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("write binary: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("write binary: %w", err)
	}
	if err := checkRuns(tmpPath, version); err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	return install(execPath, tmpPath, version)
}

// install puts the new binary in place and keeps the old one for a rollback.
func install(execPath, newPath, version string) error {
	err := replaceBinary(execPath, newPath, version)
	if err == nil {
		return nil
	}
	os.Remove(trialPath(execPath))
	// Only an install directory this process cannot write to is worth another
	// way. `install` deletes the target first, so on a full disk it leaves half
	// a binary behind, and an agent that cannot start again.
	if !errors.Is(err, fs.ErrPermission) && !errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("replace %s: %w", execPath, err)
	}
	slog.Info("Replacing the binary failed, trying sudo", "error", err)
	// There is no backup here, so no trial either.
	if err := exec.Command("sudo", "-n", "install", "-m", "755", newPath, execPath).Run(); err != nil {
		return fmt.Errorf("cannot replace %s (read-only filesystem?): %w", execPath, err)
	}
	return nil
}

// replaceBinary leaves execPath untouched unless everything worked.
func replaceBinary(execPath, newPath, version string) error {
	backup := backupPath(execPath)
	_ = os.Remove(backup)
	// A link takes no space. The binary is only ever replaced, never written to.
	if err := os.Link(execPath, backup); err != nil {
		if err := copyFile(execPath, backup); err != nil {
			os.Remove(backup)
			return err
		}
	}
	if err := writeTrial(execPath, trial{Version: version}); err != nil {
		return err
	}
	if err := os.Rename(newPath, execPath); err == nil {
		return nil
	}
	// newPath is on another filesystem. The running binary cannot be
	// written to, but it can be replaced.
	staged := execPath + ".new"
	err := copyFile(newPath, staged)
	if err == nil {
		err = os.Rename(staged, execPath)
	}
	if err != nil {
		os.Remove(staged)
	}
	return err
}

// checkRuns starts the downloaded binary once, so that one built for another
// platform, or not matching the announced version, is never installed.
func checkRuns(path, version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if errors.Is(err, fs.ErrPermission) {
		return nil // downloaded to a noexec filesystem; the signed list says which version it is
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

// copyFile copies src to dst, handling cross-filesystem moves.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return out.Close()
}

func restartService() {
	// systemctl restart is the only safe path — it stops the old instance
	// fully before starting a new one, preventing duplicate processes.
	// The signal fallback is intentionally removed: sending SIGINT while
	// systemctl restart is also running causes a race where two instances
	// are alive simultaneously (old one shutting down, new one starting).
	err := exec.Command("systemctl", "restart", "warnhack-server-agent").Run()
	if err != nil && !endedByStop(err) {
		slog.Error("Failed to restart service via systemctl — manual restart required", "error", err)
	}
}

// endedByStop tells a systemctl that the restart itself ended from one that
// failed: it runs in the service's own unit, which systemd stops as a whole.
func endedByStop(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGTERM
}

// RestartRunning restarts the service after Install, if it runs.
func RestartRunning() error {
	if out, err := exec.Command("systemctl", "try-restart", "warnhack-server-agent").CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// StartPeriodicCheck looks for updates at the specified interval and installs
// them once nothing is running that a restart would end (see defer.go). With
// automatic off it only writes to the log that there is one.
func StartPeriodicCheck(apiURL string, intervalHours int, automatic bool, host Host) {
	if intervalHours <= 0 {
		intervalHours = 1
	}
	s := &scheduler{
		host:     host,
		interval: time.Duration(intervalHours) * time.Hour,
		busy:     host.busy,
		warn:     host.warn,
		now:      time.Now,
		check:    func() (versionInfo, error) { return available(apiURL) },
		apply:    func(r versionInfo, force bool) error { return apply(r, force, host) },
	}
	if !automatic {
		slog.Info("Automatic updates are off (AUTO_UPDATE). To install one: sudo warnhack-server-agent --update")
		s.check = announce(s.check)
	}
	go func() {
		time.Sleep(30 * time.Second)
		for {
			time.Sleep(s.step())
		}
	}()
}

// GetVersion returns the current version string.
func GetVersion() string {
	return Version
}

// LatestVersion asks the backend which agent version it currently serves.
// apiURL overrides the default backend. Agents up to 4.36 saved an address at
// GitHub in their settings that never had anything to do with updates; such
// addresses are ignored.
func LatestVersion(apiURL string) (string, error) {
	release, err := latestRelease(apiURL)
	return release.Version, err
}

func latestRelease(apiURL string) (versionInfo, error) {
	checkURL := downloadURL + "/version"
	if apiURL != "" && !strings.Contains(apiURL, "github") {
		checkURL = strings.TrimRight(apiURL, "/") + "/version"
	}

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(checkURL)
	if err != nil {
		return versionInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return versionInfo{}, fmt.Errorf("version check: HTTP %d", resp.StatusCode)
	}

	var info versionInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return versionInfo{}, fmt.Errorf("version check: %w", err)
	}
	info.Version = strings.TrimPrefix(info.Version, "v")
	return info, nil
}

// IsNewer reports whether version a is strictly newer than version b.
func IsNewer(a, b string) bool { return isNewer(a, b) }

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

// lastUpdateFile is a variable for the tests. Empty means the runtime folder.
var lastUpdateFile string

func markerPath() string {
	if lastUpdateFile != "" {
		return lastUpdateFile
	}
	dir, err := runtimedir.Path()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, runtimedir.Prefix+"last-update")
}

// recentlyUpdated checks if an update happened in the last 10 minutes
func recentlyUpdated() bool {
	info, err := os.Stat(markerPath())
	if err != nil {
		return false
	}
	return time.Since(info.ModTime()) < 10*time.Minute
}

// markUpdated creates a marker file to prevent update loops
func markUpdated() {
	os.WriteFile(markerPath(), []byte(time.Now().Format(time.RFC3339)), 0644)
}
