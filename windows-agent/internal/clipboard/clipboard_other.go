//go:build !windows

package clipboard

import "runtime"

type notWindows struct{}

func (notWindows) Error() string { return "clipboard is Windows-only, built for " + runtime.GOOS }

// System returns a clipboard that fails off Windows, so non-Windows builds compile and clipboard
// sync is simply absent rather than crashing.
func System() Clipboard { return stub{} }

type stub struct{}

func (stub) GetText() (string, error) { return "", notWindows{} }
func (stub) SetText(string) error     { return notWindows{} }
func (stub) SequenceNumber() uint32   { return 0 }
