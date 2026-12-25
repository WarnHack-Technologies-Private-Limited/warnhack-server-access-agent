// Package platform detects the Windows host's version and architecture and
// decides whether it is inside the supported set.
//
// Supported_Windows_Version (glossary): Windows 10 build 1809
// or later, Windows 11, Windows Server 2019, 2022, or 2025 — x64 only.
//
// Every one of those releases has an OS build number of 17763 or higher
// (Windows 10 1809 and Server 2019 are both 17763; Server 2022 is 20348;
// Windows 11 starts at 22000; Server 2025 is 26100), so a single build-number
// floor plus an architecture check covers the whole set without enumerating
// product names — which is what a future release would break.
package platform

import (
	"fmt"
	"runtime"
)

// MinSupportedBuild is the OS build number of Windows 10 1809 / Server 2019.
const MinSupportedBuild = 17763

// Info describes the host, and is what the agent reports at enrollment and on
// each control connection.
type Info struct {
	OsFamily string `json:"osFamily"` // always "windows" for this agent
	Version  string `json:"osVersion"`
	Build    string `json:"osBuild"`
	Arch     string `json:"arch"`
}

// UnsupportedError explains why a host is outside the supported set.
//
// The agent reports an unsupported-platform category
// and exits non-zero without registering a service or enrolling a server record.
// The category is stable; Detail is for the operator, not for an API response.
type UnsupportedError struct {
	Category string // always "unsupported-platform"
	Detail   string
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("%s: %s", e.Category, e.Detail)
}

func unsupported(format string, args ...any) *UnsupportedError {
	return &UnsupportedError{Category: "unsupported-platform", Detail: fmt.Sprintf(format, args...)}
}

// checkArch is shared by every build of this package: the spec is x64-only, and
// ARM64 Windows hosts are explicitly out of scope.
func checkArch() error {
	if runtime.GOARCH != "amd64" {
		return unsupported("architecture %s is not supported; x64 only", runtime.GOARCH)
	}
	return nil
}
