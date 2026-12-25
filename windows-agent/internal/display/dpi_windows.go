//go:build windows

package display

import (
	"fmt"
)

var (
	procSetProcessDpiAwarenessContext = modUser32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware            = modUser32.NewProc("SetProcessDPIAware")
)

// dpiAwarenessContextPerMonitorAwareV2 is DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, a
// pseudo-handle defined as ((DPI_AWARENESS_CONTEXT)-4).
const dpiAwarenessContextPerMonitorAwareV2 = ^uintptr(3)

// EnableDPIAwareness makes this process per-monitor DPI aware.
//
// Without it, Windows virtualises every geometry API for this process on a scaled display:
// at 125% a 1920x1080 panel reports 1536x864 through GetSystemMetrics, while Desktop
// Duplication still captures 1920x1080 physical pixels. The viewer sends pointer
// coordinates in captured pixels, so normalising them against the virtualised size puts
// every click 25% too far right and down — and anything in the last fifth of the screen
// clamps to the edge. Capture and injection must agree on one coordinate space, and
// physical pixels are the only one Desktop Duplication offers.
//
// Must run before any window, DXGI or GDI call. Calling it twice, or after awareness was
// already set by a manifest, fails with ERROR_ACCESS_DENIED; that is reported, not fatal.
func EnableDPIAwareness() error {
	// Windows 10 1703+. The agent's minimum build (1809) always has it, but the fallback
	// keeps an older or stripped host system-aware rather than unaware.
	if err := procSetProcessDpiAwarenessContext.Find(); err == nil {
		ret, _, callErr := procSetProcessDpiAwarenessContext.Call(dpiAwarenessContextPerMonitorAwareV2)
		if ret != 0 {
			return nil
		}
		return fmt.Errorf("SetProcessDpiAwarenessContext(per-monitor v2): %w", callErr)
	}
	if ret, _, callErr := procSetProcessDPIAware.Call(); ret == 0 {
		return fmt.Errorf("SetProcessDPIAware: %w", callErr)
	}
	return nil
}
