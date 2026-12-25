package updater

import (
	"os"
	"path/filepath"
	"testing"
)

// Any local user could create the old marker in /tmp, and so stop all updates.
func TestMarkerOfOthersDoesNotStopUpdates(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	old := lastUpdateFile
	t.Setenv("HOME", t.TempDir())
	lastUpdateFile = markerPath()
	t.Cleanup(func() { lastUpdateFile = old })
	if err := os.WriteFile(filepath.Join(os.TempDir(), "warnhack-local-agent-last-update"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if recentlyUpdated() {
		t.Error("the marker of another user was believed")
	}
	markUpdated()
	if !recentlyUpdated() {
		t.Error("the agent does not find its own marker")
	}
}
