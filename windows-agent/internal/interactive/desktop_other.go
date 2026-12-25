//go:build !windows

package interactive

import "errors"

// ReattachInputDesktop is Windows-only. The stub keeps the module building on the Linux CI
// runner; the capture helper on Windows uses the real implementation.
func ReattachInputDesktop() error {
	return errors.New("desktop reattach is only available on Windows")
}
