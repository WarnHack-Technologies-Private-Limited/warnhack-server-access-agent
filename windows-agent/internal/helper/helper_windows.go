//go:build windows

package helper

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	userenv  = windows.NewLazySystemDLL("userenv.dll")

	procWTSQueryUserToken       = wtsapi32.NewProc("WTSQueryUserToken")
	procCreateEnvironmentBlock  = userenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = userenv.NewProc("DestroyEnvironmentBlock")
)

// Process is a launched helper.
type Process struct {
	PID       uint32
	SessionID uint32
	handle    windows.Handle
	thread    windows.Handle
}

// Close releases the handles. Does not terminate the process.
func (p *Process) Close() {
	if p.thread != 0 {
		windows.CloseHandle(p.thread)
		p.thread = 0
	}
	if p.handle != 0 {
		windows.CloseHandle(p.handle)
		p.handle = 0
	}
}

// Terminate kills the helper.
func (p *Process) Terminate() error {
	if p.handle == 0 {
		return nil
	}
	return windows.TerminateProcess(p.handle, 1)
}

// Wait blocks until the helper exits and returns its exit code.
func (p *Process) Wait() (uint32, error) {
	if p.handle == 0 {
		return 0, fmt.Errorf("process handle is closed")
	}
	if _, err := windows.WaitForSingleObject(p.handle, windows.INFINITE); err != nil {
		return 0, fmt.Errorf("wait for helper: %w", err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.handle, &code); err != nil {
		return 0, fmt.Errorf("get helper exit code: %w", err)
	}
	return code, nil
}

// Launch starts a process inside the given session's interactive desktop.
//
// Requires SeTcbPrivilege, which LocalSystem has and Administrators do not.
func Launch(opts Options) (*Process, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}

	// WTSQueryUserToken gives the logged-on user's token for that session. This is the call
	// that needs SeTcbPrivilege, and it is where an Administrator-but-not-SYSTEM caller
	// fails.
	var userToken windows.Token
	ret, _, err := procWTSQueryUserToken.Call(
		uintptr(opts.SessionID),
		uintptr(unsafe.Pointer(&userToken)),
	)
	if ret == 0 {
		switch err {
		case windows.ERROR_PRIVILEGE_NOT_HELD:
			return nil, ErrPrivilegeNotHeld
		case windows.ERROR_NO_TOKEN, windows.ERROR_FILE_NOT_FOUND:
			// A session with nobody logged on has no token. Not an error in itself — the
			// caller waits for someone to log on.
			return nil, ErrNoUserToken
		default:
			return nil, fmt.Errorf("WTSQueryUserToken(session %d): %w", opts.SessionID, err)
		}
	}
	defer userToken.Close()

	// CreateProcessAsUser needs a PRIMARY token; WTSQueryUserToken already returns one, but
	// duplicating it gives a token this process owns outright and can adjust safely.
	var primary windows.Token
	if err := windows.DuplicateTokenEx(
		userToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityIdentification,
		windows.TokenPrimary,
		&primary,
	); err != nil {
		return nil, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primary.Close()

	// The user's environment block. Without it the helper inherits the service's
	// environment, where USERPROFILE, APPDATA and TEMP all point at the SYSTEM profile —
	// which is both wrong and a way to leave files somewhere nobody looks.
	//
	// Declared as *uint16 rather than uintptr so no uintptr-to-pointer conversion is
	// needed later; that conversion is what `go vet` flags, and for good reason.
	var envBlock *uint16
	if ret, _, err := procCreateEnvironmentBlock.Call(
		uintptr(unsafe.Pointer(&envBlock)),
		uintptr(primary),
		0, // do not inherit the caller's environment
	); ret == 0 {
		return nil, fmt.Errorf("CreateEnvironmentBlock: %w", err)
	}
	defer procDestroyEnvironmentBlock.Call(uintptr(unsafe.Pointer(envBlock)))

	desktop, err := windows.UTF16PtrFromString(opts.DesktopOrDefault())
	if err != nil {
		return nil, fmt.Errorf("desktop name: %w", err)
	}

	si := windows.StartupInfo{
		Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})),
		// Attaching to winsta0\default is what gives the helper a desktop at all. Omit it
		// and every capture and input call fails in a way that looks like a permission
		// problem rather than a missing desktop.
		Desktop: desktop,
	}
	var pi windows.ProcessInformation

	cmdLine := buildCommandLine(opts.ExePath, opts.Args)
	cmdLinePtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		return nil, fmt.Errorf("command line: %w", err)
	}
	exePtr, err := windows.UTF16PtrFromString(opts.ExePath)
	if err != nil {
		return nil, fmt.Errorf("executable path: %w", err)
	}

	// CREATE_UNICODE_ENVIRONMENT is mandatory when passing a block from
	// CreateEnvironmentBlock, which is always Unicode. Omitting it makes the child see a
	// garbled environment.
	//
	// CREATE_NO_WINDOW (not CREATE_NEW_CONSOLE): the helper is a background capture process on
	// the user's interactive desktop. CREATE_NEW_CONSOLE pops a visible console window on that
	// desktop — which the remote viewer then sees and which looks like a stray cmd prompt. The
	// helper needs no console I/O, so it runs windowless.
	const flags = windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NO_WINDOW

	if err := windows.CreateProcessAsUser(
		primary,
		exePtr,
		cmdLinePtr,
		nil, // process attributes
		nil, // thread attributes
		false,
		flags,
		envBlock,
		nil, // inherit the user's current directory
		&si,
		&pi,
	); err != nil {
		return nil, fmt.Errorf("CreateProcessAsUser(session %d): %w", opts.SessionID, err)
	}

	p := &Process{
		PID:    pi.ProcessId,
		handle: pi.Process,
		thread: pi.Thread,
	}

	// Confirm the child actually landed where intended rather than trusting the request.
	// A helper silently running in session 0 would capture nothing and look like a capture
	// bug rather than a launch bug.
	var actual uint32
	if err := windows.ProcessIdToSessionId(pi.ProcessId, &actual); err == nil {
		p.SessionID = actual
	}
	return p, nil
}

// LaunchAsSystem starts a process in the given session using this process's own token
// retargeted to that session, instead of a logged-on user's token.
//
// The capture helper uses it for every session (see interactive.Placement.AsSystem): a
// user's filtered token cannot inject input into elevated windows.
//
// It is also the only path for a session with nobody logged on. Launch cannot serve that case:
// WTSQueryUserToken has no token to return, so it fails with ErrNoUserToken. Yet the console
// session before logon is exactly when the desktop must be captured — otherwise a user can
// never reach the logon screen to log on in the first place, and the agent is only usable on
// a machine somebody has already signed into locally.
//
// Pair it with DesktopWinlogon. The logon screen is drawn on the secure desktop, and only
// SYSTEM may attach to that, which is the other reason this cannot run as an Administrator.
//
// Requires SeTcbPrivilege for the session retarget, same as Launch.
func LaunchAsSystem(opts Options) (*Process, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if !HasTcbPrivilege() {
		// Checked up front because SetTokenInformation's failure for this reason is
		// ERROR_PRIVILEGE_NOT_HELD from a call that looks unrelated to privileges.
		return nil, ErrPrivilegeNotHeld
	}

	// TOKEN_ADJUST_SESSIONID is the unusual right here and the one that is easy to omit;
	// without it the SetTokenInformation below fails with access denied even as SYSTEM.
	var self windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|
			windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ADJUST_SESSIONID,
		&self,
	); err != nil {
		return nil, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer self.Close()

	// Duplicate before modifying: the session ID must not be changed on the token this
	// process is actually running under.
	var primary windows.Token
	if err := windows.DuplicateTokenEx(
		self,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primary,
	); err != nil {
		return nil, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primary.Close()

	// The retarget itself. A token carries the session it belongs to, and CreateProcessAsUser
	// places the child in the token's session — not in a session named by any argument. So
	// this assignment, not the launch call, is what decides where the process lands.
	session := opts.SessionID
	if err := windows.SetTokenInformation(
		primary,
		uint32(windows.TokenSessionId),
		(*byte)(unsafe.Pointer(&session)),
		uint32(unsafe.Sizeof(session)),
	); err != nil {
		if err == windows.ERROR_PRIVILEGE_NOT_HELD {
			return nil, ErrPrivilegeNotHeld
		}
		return nil, fmt.Errorf("SetTokenInformation(TokenSessionId=%d): %w", session, err)
	}

	desktop, err := windows.UTF16PtrFromString(opts.DesktopOrDefault())
	if err != nil {
		return nil, fmt.Errorf("desktop name: %w", err)
	}
	si := windows.StartupInfo{
		Cb:      uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop: desktop,
	}
	var pi windows.ProcessInformation

	cmdLinePtr, err := windows.UTF16PtrFromString(buildCommandLine(opts.ExePath, opts.Args))
	if err != nil {
		return nil, fmt.Errorf("command line: %w", err)
	}
	exePtr, err := windows.UTF16PtrFromString(opts.ExePath)
	if err != nil {
		return nil, fmt.Errorf("executable path: %w", err)
	}

	// No CreateEnvironmentBlock here, unlike Launch: there is no user profile to build an
	// environment from. The child inherits the service's environment, which is correct for a
	// pre-logon helper — it must not be writing into any user's profile.
	if err := windows.CreateProcessAsUser(
		primary,
		exePtr,
		cmdLinePtr,
		nil,
		nil,
		false,
		windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NO_WINDOW,
		nil,
		nil,
		&si,
		&pi,
	); err != nil {
		return nil, fmt.Errorf("CreateProcessAsUser as SYSTEM into session %d: %w", opts.SessionID, err)
	}

	p := &Process{PID: pi.ProcessId, handle: pi.Process, thread: pi.Thread}
	var actual uint32
	if err := windows.ProcessIdToSessionId(pi.ProcessId, &actual); err == nil {
		p.SessionID = actual
	}
	return p, nil
}

// buildCommandLine assembles a Windows command line, quoting arguments that need it.
//
// Windows passes a single string and each program parses it, so a path containing a space —
// `C:\Program Files\...`, which is where this agent installs — must be quoted or the child
// sees two arguments.
func buildCommandLine(exe string, args []string) string {
	var b strings.Builder
	b.WriteString(quoteArg(exe))
	for _, a := range args {
		b.WriteByte(' ')
		b.WriteString(quoteArg(a))
	}
	return b.String()
}

func quoteArg(a string) string {
	if a != "" && !strings.ContainsAny(a, ` "	`) {
		return a
	}
	// Escape embedded quotes, then wrap.
	return `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
}

// CurrentProcessSessionID returns the session this process runs in.
func CurrentProcessSessionID() (uint32, error) {
	var id uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &id); err != nil {
		return 0, err
	}
	return id, nil
}

// HasTcbPrivilege reports whether this process holds SeTcbPrivilege.
//
// Worth checking before attempting a launch so the failure message can name the cause
// instead of surfacing a bare Win32 error. An elevated Administrator does NOT hold this
// privilege; LocalSystem does.
func HasTcbPrivilege() bool {
	var luid windows.LUID
	name, err := windows.UTF16PtrFromString("SeTcbPrivilege")
	if err != nil {
		return false
	}
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return false
	}

	token := windows.GetCurrentProcessToken()

	// Two-call pattern: ask for the required size, then read. The privilege list is
	// variable-length, so there is no fixed struct to read into.
	var size uint32
	err = windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &size)
	if size == 0 {
		return false
	}
	buf := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], size, &size); err != nil {
		return false
	}

	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	if tp.PrivilegeCount == 0 {
		return false
	}
	privs := unsafe.Slice(&tp.Privileges[0], tp.PrivilegeCount)
	for _, p := range privs {
		if p.Luid == luid {
			return true
		}
	}
	return false
}
