//go:build !windows

package interactive

import "errors"

// RepairDisconnected is unavailable off Windows. The stub exists so the module builds
// and tests on the Linux CI runner; the real implementation is tscon_windows.go.
func RepairDisconnected(sessionID uint32) error {
	return errors.New("tscon repair is only available on Windows")
}
