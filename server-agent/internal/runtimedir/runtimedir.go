// Package runtimedir gives the agent a folder for short-lived files that nobody
// else can write to.
//
// SECURITY: /tmp is open to every local user. With names that can be foreseen
// there, another user could hold back updates, read the commands typed in a root
// terminal, or get his own file run by a root shell. Our service file gives the
// agent a private /tmp, but the agent must not depend on how it is started.
package runtimedir

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// Standard is where the folder normally is.
const Standard = "/run/warnhack"

// standard is a variable for the tests.
var standard = Standard

// Prefix starts the name of every file in the folder. Clean removes only these.
const Prefix = "warnhack-"

var (
	mu      sync.Mutex
	current string
)

// Path returns the folder, and makes it if necessary. Other users may pass
// through it, because a shell of RUN_AS_USER has to reach its files, but not list it.
func Path() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if current != "" && check(current) == nil {
		return current, nil
	}
	err := os.Mkdir(standard, 0711)
	if err == nil || os.IsExist(err) {
		err = check(standard)
	}
	if err == nil {
		// Not left to the umask, nor to an earlier start.
		err = os.Chmod(standard, 0711)
	}
	if err == nil {
		current = standard
		return current, nil
	}
	dir, tmpErr := os.MkdirTemp("", Prefix)
	if tmpErr != nil {
		return "", fmt.Errorf("no folder for temporary files: %w; %w", err, tmpErr)
	}
	if err := os.Chmod(dir, 0711); err != nil {
		return "", err
	}
	slog.Info("Temporary files are in another folder than usual", "folder", dir, "reason", err)
	current = dir
	return current, nil
}

// check refuses a folder that belongs to somebody else, is open for others, or is a link.
func check(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("%s is not a folder that only this user can write to", dir)
	}
	return nil
}

// Clean removes what a crashed agent left behind, except for the paths to keep.
// Only for the one running agent.
func Clean(keep ...string) {
	if check(standard) != nil {
		return
	}
	entries, _ := os.ReadDir(standard)
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), Prefix) && !slices.Contains(keep, filepath.Join(standard, e.Name())) {
			_ = os.Remove(filepath.Join(standard, e.Name()))
		}
	}
}
