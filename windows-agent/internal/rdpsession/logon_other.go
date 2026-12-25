//go:build !windows

package rdpsession

import "errors"

// logonInteractive is unavailable off Windows. The stub exists so the module builds and
// tests on the Linux CI runner; the real implementation is logon_windows.go.
func logonInteractive(user, domain string, secret []byte) (uint32, error) {
	return 0, errors.New("interactive logon is only available on Windows")
}
