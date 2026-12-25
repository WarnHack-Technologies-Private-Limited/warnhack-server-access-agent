//go:build windows

package rdpsession

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserW = advapi32.NewProc("LogonUserW")
)

// LOGON32 constants. Interactive logon creates a desktop session; the default provider
// lets Windows pick the authentication package (password, smart card, and so on).
const (
	logon32LogonInteractive = 2
	logon32ProviderDefault  = 0
)

// logonInteractive establishes an interactive logon for the given account and returns
// the session id the logon produced.
//
// LogonUser itself does not attach a process to the session: it creates (or joins) the
// session and yields a token. The token's TokenSessionId is the authoritative answer for
// where the desktop lives — WTSGetActiveConsoleSessionId is not, because it can return the
// wrong session (see internal/winsession).
//
// SECURITY: the password is converted to a UTF-16 string for the one call and is not
// retained. The []byte remains owned by Credential and is zeroed by Clear; the temporary
// string copy is collected by the GC and is the known cost of the Win32 API surface.
func logonInteractive(user, domain string, secret []byte) (uint32, error) {
	userPtr, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return 0, fmt.Errorf("username: %w", err)
	}
	domainPtr, err := windows.UTF16PtrFromString(domain)
	if err != nil {
		return 0, fmt.Errorf("domain: %w", err)
	}
	secretPtr, err := windows.UTF16PtrFromString(string(secret))
	if err != nil {
		return 0, fmt.Errorf("password: %w", err)
	}

	var token windows.Token
	ret, _, callErr := procLogonUserW.Call(
		uintptr(unsafe.Pointer(userPtr)),
		uintptr(unsafe.Pointer(domainPtr)),
		uintptr(unsafe.Pointer(secretPtr)),
		logon32LogonInteractive,
		logon32ProviderDefault,
		uintptr(unsafe.Pointer(&token)),
	)
	if ret == 0 {
		// callErr is the Win32 error. It must never contain the password, and it does
		// not: LogonUser reports only a status code.
		return 0, fmt.Errorf("LogonUser(%s): %w", user, callErr)
	}
	defer token.Close()

	var sessionID uint32
	var retLen uint32
	if err := windows.GetTokenInformation(
		token,
		windows.TokenSessionId,
		(*byte)(unsafe.Pointer(&sessionID)),
		uint32(unsafe.Sizeof(sessionID)),
		&retLen,
	); err != nil {
		return 0, fmt.Errorf("session id for %s: %w", user, err)
	}
	return sessionID, nil
}
