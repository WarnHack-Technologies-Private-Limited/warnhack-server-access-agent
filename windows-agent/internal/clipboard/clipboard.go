// Package clipboard reads and writes the Windows clipboard's text, for clipboard sync between
// the remote desktop and the browser.
//
// The platform-independent surface lives here so callers typecheck on any OS; the Win32 calls
// are in clipboard_windows.go and a stub covers everything else.
package clipboard

// Clipboard is the text clipboard of the session the helper runs in.
//
// SequenceNumber lets a watcher detect a change without reading the (possibly large, possibly
// non-text) contents every poll: it bumps on every clipboard write, system-wide. GetText and
// SetText deal only in UTF-8 text; non-text clipboard contents read back as empty.
type Clipboard interface {
	GetText() (string, error)
	SetText(text string) error
	SequenceNumber() uint32
}
