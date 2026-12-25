// Package files serves the WarnHack file manager (FILE_LIST, FILE_DOWNLOAD, FILE_UPLOAD,
// FILE_OP) on a Windows host, over the agent's control connection.
//
// The browser file manager, the backend frame guard and folder-limited shares all speak POSIX
// paths: "/" is the root and segments are joined with "/". Rather than teach every one of them
// about drive letters and backslashes, this package presents Windows as a virtual POSIX tree:
//
//	/                      the signed-in user's Desktop, Documents, Downloads and Home, then
//	                       every drive (C:, D:, …)
//	/Desktop/report.pdf    <the user's Desktop folder>\report.pdf (OneDrive redirection included)
//	/C:/Users/admin/x.txt  C:\Users\admin\x.txt
//
// Every operation runs as the signed-in Windows user, never as the SYSTEM account the agent's
// service runs under — see FS.
package files

import (
	"errors"
	"fmt"
	"strings"
)

// Alias names shown at the root, in display order. Each maps to a known folder of the signed-in
// user. They never contain ':', which is what keeps them distinct from drive names.
const (
	AliasDesktop   = "Desktop"
	AliasDocuments = "Documents"
	AliasDownloads = "Downloads"
	AliasHome      = "Home"
)

// Aliases lists the root aliases in the order the file manager shows them.
var Aliases = []string{AliasDesktop, AliasDocuments, AliasDownloads, AliasHome}

// Kind says what a virtual path refers to.
type Kind int

const (
	// KindRoot is "/", the virtual listing of aliases and drives. It has no native path.
	KindRoot Kind = iota
	// KindAlias is a path under one of the user's known folders, e.g. /Desktop/a.txt.
	KindAlias
	// KindDrive is a path under a drive, e.g. /C:/Windows.
	KindDrive
)

// VPath is a parsed, validated virtual path.
type VPath struct {
	Kind Kind
	// Alias is set for KindAlias: one of the Alias* constants.
	Alias string
	// Drive is set for KindDrive: an upper-case letter A–Z.
	Drive byte
	// Segments are the path components below the alias or drive. Empty means the alias or
	// drive root itself.
	Segments []string
}

// ErrBadPath is returned for any path this package refuses to interpret. The message is safe to
// show to the user; it never echoes a native path.
var ErrBadPath = errors.New("invalid path")

// IsTop reports whether the path is "/" or an alias or drive root — places that can be listed
// but must never be deleted, renamed or overwritten. Deleting "/Desktop" would delete the user's
// entire Desktop folder.
func (v VPath) IsTop() bool {
	return v.Kind == KindRoot || len(v.Segments) == 0
}

// String renders the canonical virtual form, e.g. "/C:/Users/admin" or "/Desktop".
func (v VPath) String() string {
	var head string
	switch v.Kind {
	case KindRoot:
		return "/"
	case KindAlias:
		head = "/" + v.Alias
	case KindDrive:
		head = "/" + string(v.Drive) + ":"
	}
	if len(v.Segments) == 0 {
		return head
	}
	return head + "/" + strings.Join(v.Segments, "/")
}

// Parse validates a virtual path from the browser.
//
// It is deliberately strict, because the result becomes a native Windows path:
//
//   - ".." is refused outright rather than cleaned away. The file manager builds every path
//     from a listing and never needs it, while a folder-limited share is enforced by the backend
//     on the path *string* — cleaning here, after that check, would let "/C:/Users/me/../../x"
//     pass the check and escape the limit.
//   - A backslash inside a segment is refused: Windows treats it as a separator, so it would
//     smuggle extra path components past the "/" split.
//   - ':' outside the drive is refused: it names an NTFS alternate data stream ("a.txt:secret").
//   - Device names (CON, NUL, COM1, …) are refused: they open devices, not files.
//   - Trailing dots and spaces are refused: Windows silently strips them, so "a." and "a" would
//     be the same file to the OS but different strings to the backend's checks.
func Parse(p string) (VPath, error) {
	if p == "" || p == "/" {
		return VPath{Kind: KindRoot}, nil
	}
	if !strings.HasPrefix(p, "/") {
		return VPath{}, fmt.Errorf("%w: must start with /", ErrBadPath)
	}
	if strings.ContainsRune(p, 0) {
		return VPath{}, fmt.Errorf("%w: contains a NUL byte", ErrBadPath)
	}

	raw := strings.Split(strings.TrimPrefix(p, "/"), "/")
	parts := raw[:0:0]
	for _, s := range raw {
		// Empty segments come from "//" or a trailing "/"; they carry no meaning.
		if s == "" {
			continue
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return VPath{Kind: KindRoot}, nil
	}

	head, rest := parts[0], parts[1:]
	var v VPath
	switch {
	case isDriveName(head):
		v = VPath{Kind: KindDrive, Drive: upper(head[0])}
	case isAlias(head):
		v = VPath{Kind: KindAlias, Alias: canonicalAlias(head)}
	default:
		return VPath{}, fmt.Errorf("%w: %q is not a drive or a known folder", ErrBadPath, head)
	}

	for _, s := range rest {
		if err := validSegment(s); err != nil {
			return VPath{}, err
		}
	}
	v.Segments = append([]string(nil), rest...)
	return v, nil
}

// Join returns the virtual path of a child entry.
func (v VPath) Join(name string) (VPath, error) {
	if v.Kind == KindRoot {
		return Parse("/" + name)
	}
	if err := validSegment(name); err != nil {
		return VPath{}, err
	}
	out := v
	out.Segments = append(append([]string(nil), v.Segments...), name)
	return out, nil
}

// Parent returns the containing directory. The parent of an alias or drive root is "/".
func (v VPath) Parent() VPath {
	if len(v.Segments) == 0 {
		return VPath{Kind: KindRoot}
	}
	out := v
	out.Segments = append([]string(nil), v.Segments[:len(v.Segments)-1]...)
	return out
}

// Base returns the last segment, or "" for a top-level path.
func (v VPath) Base() string {
	if len(v.Segments) == 0 {
		return ""
	}
	return v.Segments[len(v.Segments)-1]
}

// SameTop reports whether two paths live under the same alias or drive. A rename across them is
// refused: on Windows it is a cross-volume copy-and-delete, which is not what "rename" promises
// and is far too easy to trigger by accident on a large folder.
func (v VPath) SameTop(o VPath) bool {
	return v.Kind == o.Kind && v.Alias == o.Alias && v.Drive == o.Drive
}

// NativeJoin builds the native Windows path below base (an alias folder or "C:\").
func NativeJoin(base string, segments []string) string {
	if len(segments) == 0 {
		return base
	}
	b := strings.TrimRight(base, `\`)
	return b + `\` + strings.Join(segments, `\`)
}

// DriveRoot is the native root of a drive letter, e.g. `C:\`.
func DriveRoot(letter byte) string { return string(upper(letter)) + `:\` }

func validSegment(s string) error {
	switch {
	case s == "." || s == "..":
		return fmt.Errorf("%w: %q is not allowed", ErrBadPath, s)
	case strings.ContainsAny(s, `\:*?"<>|`):
		return fmt.Errorf("%w: %q contains a character Windows does not allow in a name", ErrBadPath, s)
	case strings.HasSuffix(s, ".") || strings.HasSuffix(s, " "):
		return fmt.Errorf("%w: %q ends with a dot or space", ErrBadPath, s)
	case isReservedName(s):
		return fmt.Errorf("%w: %q is a reserved Windows device name", ErrBadPath, s)
	case len(s) > 255:
		return fmt.Errorf("%w: a name is longer than 255 characters", ErrBadPath)
	}
	for _, r := range s {
		if r < 0x20 {
			return fmt.Errorf("%w: %q contains a control character", ErrBadPath, s)
		}
	}
	return nil
}

// isReservedName reports a Windows device name, which is reserved with or without an extension
// ("NUL" and "nul.txt" both open the null device).
func isReservedName(s string) bool {
	stem := strings.ToUpper(s)
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	stem = strings.TrimRight(stem, " ")
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	for _, prefix := range []string{"COM", "LPT"} {
		if !strings.HasPrefix(stem, prefix) {
			continue
		}
		// COM1–COM9 and LPT1–LPT9, plus the superscript forms Windows also reserves (COM¹ …).
		// Compared as runes: the superscripts are multi-byte in UTF-8.
		tail := []rune(stem[len(prefix):])
		if len(tail) == 1 {
			switch c := tail[0]; {
			case c >= '1' && c <= '9', c == '¹', c == '²', c == '³':
				return true
			}
		}
	}
	return false
}

func isDriveName(s string) bool {
	return len(s) == 2 && s[1] == ':' && isLetter(s[0])
}

func isAlias(s string) bool { return canonicalAlias(s) != "" }

// canonicalAlias matches case-insensitively — Windows itself is case-insensitive, and a share
// limited to "/desktop" should mean the same folder as "/Desktop".
func canonicalAlias(s string) string {
	for _, a := range Aliases {
		if strings.EqualFold(a, s) {
			return a
		}
	}
	return ""
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func upper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}
