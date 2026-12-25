//go:build windows

package winsession

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wtsapi32                       = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSEnumerateSessionsW      = wtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySessionInformation = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory              = wtsapi32.NewProc("WTSFreeMemory")

	kernel32                         = windows.NewLazySystemDLL("kernel32.dll")
	procWTSGetActiveConsoleSessionId = kernel32.NewProc("WTSGetActiveConsoleSessionId")
)

// wtsCurrentServerHandle is the pseudo-handle for the local server.
const wtsCurrentServerHandle = 0

// wtsSessionInfo mirrors WTS_SESSION_INFOW.
type wtsSessionInfo struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

// WTS_INFO_CLASS values used here.
const (
	wtsUserName      = 5
	wtsDomainName    = 7
	wtsClientAddress = 14
)

// Enumerate lists every session on the local machine.
//
// Out-parameters are declared with their real pointer types rather than uintptr. The
// uintptr form works but trips `go vet`'s unsafe.Pointer check, and the warning is worth
// respecting: only unsafe.Pointer(&variable) is guaranteed safe, whereas resurrecting a
// pointer from a uintptr is not, even when the memory came from a system allocator.
func Enumerate() ([]Session, error) {
	var (
		info  *wtsSessionInfo
		count uint32
	)
	ret, _, err := procWTSEnumerateSessionsW.Call(
		uintptr(wtsCurrentServerHandle),
		0, // Reserved, must be 0
		1, // Version, must be 1
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&count)),
	)
	if ret == 0 {
		return nil, fmt.Errorf("WTSEnumerateSessions: %w", err)
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(info)))

	// The buffer is an array of WTS_SESSION_INFOW. Read it as a bounded slice rather
	// than doing pointer arithmetic in a loop.
	entries := unsafe.Slice(info, count)

	sessions := make([]Session, 0, count)
	for _, e := range entries {
		s := Session{
			ID:    e.SessionID,
			Name:  windows.UTF16PtrToString(e.WinStationName),
			State: State(e.State),
		}
		// A failed user or domain query is not fatal: session 0 and the listener
		// pseudo-sessions legitimately have neither, and an empty user is exactly the
		// signal Capturable() uses to reject them.
		s.User, _ = querySessionString(e.SessionID, wtsUserName)
		s.Domain, _ = querySessionString(e.SessionID, wtsDomainName)
		s.IsRemote = isRemoteSession(e.SessionID, s.Name)
		sessions = append(sessions, s)
	}
	return sessions, nil
}

// querySessionString reads a string-valued session property.
func querySessionString(sessionID uint32, infoClass uint32) (string, error) {
	var (
		buf   *uint16
		bytes uint32
	)
	ret, _, err := procWTSQuerySessionInformation.Call(
		uintptr(wtsCurrentServerHandle),
		uintptr(sessionID),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytes)),
	)
	if ret == 0 {
		return "", fmt.Errorf("WTSQuerySessionInformation(class=%d): %w", infoClass, err)
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))

	return windows.UTF16PtrToString(buf), nil
}

// isRemoteSession reports whether a session arrived over RDP.
//
// Informational only — it must not influence target selection. The measured host had its
// only real desktop in an RDP session, so preferring the console would have picked the
// wrong one.
func isRemoteSession(sessionID uint32, name string) bool {
	if name == "console" || name == "services" {
		return false
	}
	// The WinStation name is the reliable signal: "rdp-tcp#N" for an RDP session.
	// WTSClientAddress is queried only to confirm the session is reachable at all;
	// its absence is not evidence either way.
	var (
		buf   *byte
		bytes uint32
	)
	ret, _, _ := procWTSQuerySessionInformation.Call(
		uintptr(wtsCurrentServerHandle),
		uintptr(sessionID),
		uintptr(wtsClientAddress),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytes)),
	)
	if ret != 0 {
		procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	}
	return strings.HasPrefix(name, "rdp")
}

// ActiveConsoleSessionID returns what WTSGetActiveConsoleSessionId reports.
//
// Exported ONLY so diagnostics can show how far off it is. Do not use it to choose a
// capture target: on Windows Server 2022 build 20348 it returned 1 — the console,
// connected, no user — while the capturable desktop was session 2. Select() exists
// precisely so this value is never trusted.
func ActiveConsoleSessionID() uint32 {
	ret, _, _ := procWTSGetActiveConsoleSessionId.Call()
	return uint32(ret)
}

// CurrentSessionID returns the session this process is running in.
//
// A service sees 0 here, which is the signal that it must launch a helper elsewhere
// rather than attempt capture itself.
func CurrentSessionID() (uint32, error) {
	var id uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &id); err != nil {
		return 0, fmt.Errorf("ProcessIdToSessionId: %w", err)
	}
	return id, nil
}
