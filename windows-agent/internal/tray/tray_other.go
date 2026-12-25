//go:build !windows

package tray

import (
	"context"
	"errors"
	"log/slog"
)

// Run is Windows-only: the tray is a Win32 notification icon. The stub lets the package build
// on the development platform, where the view logic is still unit-tested.
func Run(_ context.Context, _ *slog.Logger) error {
	return errors.New("the status tray is only available on Windows")
}
