//go:build windows

package protect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Folder restricts the agent's folder. exe is the running program.
//
// Only the standard folder: one chosen with WARNHACK_BASE_DIR may hold other things, or sit
// in a folder that does, and its permissions are the administrator's decision.
func Folder(dir, exe string) error {
	programData := os.Getenv("ProgramData")
	if programData == "" || !strings.EqualFold(filepath.Clean(dir), filepath.Join(programData, "WarnHack", "rdp-agent")) {
		return nil
	}
	return folder(filepath.Clean(dir), filepath.Clean(exe), setSecurity)
}

func setSecurity(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("security descriptor for %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("owner for %s: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("access list for %s: %w", path, err)
	}
	// The access list first and by itself: it matters more than the owner, which cannot
	// always be changed.
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("restrict %s: %w", path, err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		return fmt.Errorf("set the owner of %s: %w", path, err)
	}
	return nil
}
