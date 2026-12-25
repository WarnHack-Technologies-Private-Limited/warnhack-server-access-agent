//go:build windows

package input

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// sasPolicyKey holds SoftwareSASGeneration: 0 none, 1 services, 2 ease-of-access apps, 3 both.
const sasPolicyKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

// EnsureSASPolicy lets services generate the secure attention sequence, which SendSAS needs.
//
// Windows ships with the policy off, and SendSAS then returns with nothing happening. The bit is
// added to whatever is already set, so a host that also allows ease-of-access apps (2) keeps it.
// changed reports whether anything was written, so the caller can log a real change once.
func EnsureSASPolicy() (changed bool, err error) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, sasPolicyKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", sasPolicyKey, err)
	}
	defer k.Close()

	cur, _, err := k.GetIntegerValue("SoftwareSASGeneration")
	if err != nil && err != registry.ErrNotExist {
		return false, fmt.Errorf("read SoftwareSASGeneration: %w", err)
	}
	if cur&1 == 1 {
		return false, nil
	}
	if err := k.SetDWordValue("SoftwareSASGeneration", uint32(cur|1)); err != nil {
		return false, fmt.Errorf("set SoftwareSASGeneration: %w", err)
	}
	return true, nil
}
