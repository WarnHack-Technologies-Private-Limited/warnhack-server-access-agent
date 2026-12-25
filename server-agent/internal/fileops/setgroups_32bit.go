//go:build 386 || arm

package fileops

import "golang.org/x/sys/unix"

// The older call of these systems knows 16-bit group IDs only.
const sysSetgroups = unix.SYS_SETGROUPS32
