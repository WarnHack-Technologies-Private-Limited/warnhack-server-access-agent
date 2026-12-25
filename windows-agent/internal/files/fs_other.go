//go:build !windows

package files

import (
	"errors"
	"log/slog"
	"runtime"
)

var errNotWindows = errors.New("file transfer on this agent is Windows-only, built for " + runtime.GOOS)

// NewUserFS returns a filesystem that refuses every operation off Windows, so the module builds
// and the control client links on the Linux CI runner.
func NewUserFS(*slog.Logger) FS { return unsupportedFS{} }

type unsupportedFS struct{}

func (unsupportedFS) Do(func() error) error         { return errNotWindows }
func (unsupportedFS) Roots() ([]Root, error)        { return nil, errNotWindows }
func (unsupportedFS) Resolve(VPath) (string, error) { return "", errNotWindows }
func (unsupportedFS) SetHidden(string, bool) error  { return errNotWindows }
