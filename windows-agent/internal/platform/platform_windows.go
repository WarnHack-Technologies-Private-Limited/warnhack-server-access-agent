//go:build windows

package platform

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
)

// Detect reads the running Windows version and validates it against the
// supported set.
//
// It uses RtlGetVersion (via x/sys/windows.RtlGetVersion) rather than
// GetVersionEx, because GetVersionEx lies about the version for processes
// without a matching compatibility manifest — it reports 6.2 on Windows 10 and
// later. A manifest-dependent version check would silently reject every
// supported host.
func Detect() (Info, error) {
	if err := checkArch(); err != nil {
		return Info{}, err
	}

	v := windows.RtlGetVersion()
	build := v.BuildNumber

	info := Info{
		OsFamily: "windows",
		Version:  productName(v.MajorVersion, v.MinorVersion, build),
		Build:    fmt.Sprintf("%d", build),
		Arch:     runtime.GOARCH,
	}

	if build < MinSupportedBuild {
		return info, unsupported(
			"Windows build %d is older than the minimum supported build %d (Windows 10 1809 / Server 2019)",
			build, MinSupportedBuild,
		)
	}
	return info, nil
}

// productName gives a human-readable name for logs and the server list.
//
// It is descriptive only — the supported-set decision is made on the build
// number in Detect. Windows 11 reports major version 10, distinguished from
// Windows 10 only by a build number of 22000 or higher.
func productName(major, minor, build uint32) string {
	switch {
	case major == 10 && build >= 22000:
		return "Windows 11"
	case major == 10:
		return "Windows 10"
	default:
		return fmt.Sprintf("Windows %d.%d", major, minor)
	}
}
