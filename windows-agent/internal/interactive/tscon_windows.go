//go:build windows

package interactive

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
)

// RepairDisconnected moves a disconnected session to the console, reattaching its
// display surface.
//
// This is the measured repair for a session whose RDP connection dropped: without an
// attached display the session can neither be captured nor receive input, and
// `tscon <id> /dest:console` is what restores both. It is the agent-side
// analogue of the session-switch the viewer's RESOLUTION/refresh path never covers.
func RepairDisconnected(sessionID uint32) error {
	if sessionID == 0 {
		return fmt.Errorf("cannot tscon session 0")
	}
	// The full path: this runs as SYSTEM, and a program of the same name must not get in between.
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("find tscon: %w", err)
	}
	out, err := exec.Command(filepath.Join(system, "tscon.exe"), strconv.FormatUint(uint64(sessionID), 10), "/dest:console").CombinedOutput()
	if err != nil {
		return fmt.Errorf("tscon %d /dest:console: %v: %s", sessionID, err, out)
	}
	return nil
}
