//go:build windows

package files

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/winsession"
)

var (
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")

	procImpersonateLoggedOnUser = advapi32.NewProc("ImpersonateLoggedOnUser")
	procWTSQueryUserToken       = wtsapi32.NewProc("WTSQueryUserToken")
)

// GetDriveType results that mean "no usable volume here".
const (
	driveUnknown   = 0
	driveNoRootDir = 1
)

// userFS runs file operations as the Windows user signed in to the desktop.
//
// Impersonation is per OS thread, and Go moves goroutines between threads freely. So every
// operation is funnelled through one worker goroutine that is locked to its thread for life: it
// fetches the user's token, impersonates it, runs the job, and reverts. Nothing else ever runs
// on that thread, so an impersonated identity cannot leak into unrelated agent code — and the
// agent's SYSTEM identity can never leak into a file operation.
type userFS struct {
	log  *slog.Logger
	jobs chan job

	// token is the user's token while a job runs. Read and written only on the worker thread,
	// so it needs no lock; Roots and Resolve use it because they are only called inside Do.
	token windows.Token
}

type job struct {
	fn   func() error
	done chan error
}

// NewUserFS starts the impersonation worker.
func NewUserFS(log *slog.Logger) FS {
	if log == nil {
		log = slog.Default()
	}
	u := &userFS{log: log, jobs: make(chan job)}
	go u.worker()
	return u
}

func (u *userFS) Do(fn func() error) error {
	j := job{fn: fn, done: make(chan error, 1)}
	u.jobs <- j
	return <-j.done
}

func (u *userFS) worker() {
	// Locked and deliberately never unlocked. If RevertToSelf ever fails, this thread is still
	// wearing the user's identity; returning from a goroutine that holds the thread lock makes
	// the runtime destroy the thread rather than reuse it, which is the only safe disposal. A
	// fresh worker on a fresh thread takes over.
	runtime.LockOSThread()
	for j := range u.jobs {
		err, tainted := u.run(j.fn)
		j.done <- err
		if tainted {
			go u.worker()
			return
		}
	}
}

func (u *userFS) run(fn func() error) (err error, tainted bool) {
	tok, err := activeUserToken()
	if err != nil {
		return err, false
	}
	defer tok.Close()

	if r, _, callErr := procImpersonateLoggedOnUser.Call(uintptr(tok)); r == 0 {
		return fmt.Errorf("ImpersonateLoggedOnUser: %w", callErr), false
	}
	u.token = tok
	err = fn()
	u.token = 0

	if rerr := windows.RevertToSelf(); rerr != nil {
		u.log.Error("RevertToSelf failed; discarding the file-operation thread", "error", rerr.Error())
		return err, true
	}
	return err, false
}

// activeUserToken returns the primary token of the user on the desktop.
//
// It is the same session the remote desktop captures (winsession.Select), so "my Desktop" in the
// file manager is the Desktop the user is looking at. Under UAC this is the user's filtered,
// standard-rights token — exactly what Explorer itself runs with — so the file manager cannot
// write somewhere the user could not write without an elevation prompt.
func activeUserToken() (windows.Token, error) {
	sessions, err := winsession.Enumerate()
	if err != nil {
		return 0, fmt.Errorf("enumerate sessions: %w", err)
	}
	s, ok := pickUserSession(sessions)
	if !ok {
		return 0, ErrNoUser
	}
	var tok windows.Token
	r, _, callErr := procWTSQueryUserToken.Call(uintptr(s.ID), uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		if errors.Is(callErr, windows.ERROR_NO_TOKEN) || errors.Is(callErr, windows.ERROR_FILE_NOT_FOUND) {
			return 0, ErrNoUser
		}
		return 0, fmt.Errorf("WTSQueryUserToken(session %d): %w", s.ID, callErr)
	}
	return tok, nil
}

// pickUserSession prefers the session the desktop is captured from, and otherwise falls back to
// any session with a signed-in user (a disconnected one still has a profile and files).
func pickUserSession(sessions []winsession.Session) (winsession.Session, bool) {
	if s, err := winsession.Select(sessions); err == nil {
		return s, true
	}
	var best winsession.Session
	found := false
	for _, s := range sessions {
		if s.ID == 0 || s.User == "" {
			continue
		}
		if !found || s.ID < best.ID {
			best, found = s, true
		}
	}
	return best, found
}

func (u *userFS) Roots() ([]Root, error) {
	var out []Root
	for _, a := range Aliases {
		p, err := u.aliasPath(a)
		if err != nil {
			continue
		}
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			out = append(out, Root{Name: a, Native: p})
		}
	}

	// Enumerated while impersonating: mapped network drives belong to the user's logon session,
	// so this is what lists the user's own S: and Z: and not SYSTEM's (none).
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return out, nil
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		letter := byte('A' + i)
		root := DriveRoot(letter)
		p, err := windows.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		switch windows.GetDriveType(p) {
		case driveUnknown, driveNoRootDir:
			continue
		}
		out = append(out, Root{Name: string(letter) + ":", Native: root})
	}
	return out, nil
}

func (u *userFS) Resolve(v VPath) (string, error) {
	switch v.Kind {
	case KindAlias:
		base, err := u.aliasPath(v.Alias)
		if err != nil {
			return "", err
		}
		return NativeJoin(base, v.Segments), nil
	case KindDrive:
		return NativeJoin(DriveRoot(v.Drive), v.Segments), nil
	default:
		return "", fmt.Errorf("%w: the root has no native path", ErrBadPath)
	}
}

// aliasPath resolves a known folder through the user's token, so a Desktop redirected into
// OneDrive (the default on many Windows 11 installs) resolves to where the user's files really
// are, not to the empty C:\Users\<name>\Desktop.
func (u *userFS) aliasPath(alias string) (string, error) {
	if u.token == 0 {
		return "", errors.New("aliasPath called outside Do")
	}
	var id *windows.KNOWNFOLDERID
	switch alias {
	case AliasDesktop:
		id = windows.FOLDERID_Desktop
	case AliasDocuments:
		id = windows.FOLDERID_Documents
	case AliasDownloads:
		id = windows.FOLDERID_Downloads
	case AliasHome:
		id = windows.FOLDERID_Profile
	default:
		return "", fmt.Errorf("%w: unknown folder %q", ErrBadPath, alias)
	}
	p, err := u.token.KnownFolderPath(id, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", alias, err)
	}
	return p, nil
}

// SetHidden toggles only FILE_ATTRIBUTE_HIDDEN, leaving every other attribute (read-only,
// archive, …) as it was.
func (u *userFS) SetHidden(native string, hidden bool) error {
	p, err := windows.UTF16PtrFromString(native)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	next := attrs &^ windows.FILE_ATTRIBUTE_HIDDEN
	if hidden {
		next |= windows.FILE_ATTRIBUTE_HIDDEN
	}
	if next == 0 {
		next = windows.FILE_ATTRIBUTE_NORMAL // SetFileAttributes treats 0 as "unchanged"
	}
	if next == attrs {
		return nil
	}
	return windows.SetFileAttributes(p, next)
}
