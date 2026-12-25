//go:build !386 && !arm

package fileops

import "golang.org/x/sys/unix"

const sysSetgroups = unix.SYS_SETGROUPS
