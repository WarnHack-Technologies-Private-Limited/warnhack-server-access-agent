// Credential-based interactive logon.
//
// The parsing rules live here so they are testable on the Linux CI runner; the
// LogonUser syscall lives in logon_windows.go, with a !windows stub in logon_other.go.

package rdpsession

import "strings"

// splitUsername splits a Windows account name into (user, domain).
//
// The credential form is free text and has three legal shapes:
//
//	DOMAIN\user
//	user@example.com   (UPN — the domain is the part after the last '@')
//	user               (local account, domain empty)
//
// A bare '@' at position 0 is not a UPN separator, so it falls through to the local
// account case rather than producing an empty user.
func splitUsername(username string) (user, domain string) {
	username = strings.TrimSpace(username)
	if i := strings.IndexByte(username, '\\'); i >= 0 {
		return username[i+1:], username[:i]
	}
	if i := strings.LastIndexByte(username, '@'); i > 0 {
		return username[:i], username[i+1:]
	}
	return username, ""
}
