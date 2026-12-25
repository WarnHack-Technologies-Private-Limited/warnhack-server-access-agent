//go:build !windows

package platform

import "runtime"

// Detect always reports unsupported off Windows.
//
// This file exists so `go build ./...`, `go vet ./...`, and `go test ./...` run on
// the Linux CI runner and on developer machines. It is not a fallback: the agent
// refuses to run, as on any platform outside the
// supported set.
func Detect() (Info, error) {
	return Info{Arch: runtime.GOARCH}, unsupported(
		"this agent runs on Windows only; built for %s", runtime.GOOS,
	)
}
