//go:build !windows

package files

import (
	"fmt"
	"os"
	"syscall"
)

// fileID tells a file from another one that took its name. Only for the tests, which run on Linux.
func fileID(f *os.File) string {
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%x-%x", st.Dev, st.Ino)
}
