//go:build !windows

package protect

// Folder does nothing off Windows, where the agent only runs in tests.
func Folder(dir, exe string) error { return nil }
