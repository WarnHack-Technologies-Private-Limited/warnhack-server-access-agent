// Package smalldisk lets a test fill up a real filesystem without being root.
package smalldisk

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
)

const marker = "WARNHACK_TEST_SMALL_DISK"

// Run calls body with an empty directory on its own filesystem of the given
// size in bytes. The test runs again in a private mount namespace for that; it
// is skipped where the system does not allow one.
func Run(t *testing.T, size string, body func(t *testing.T, dir string)) {
	t.Helper()
	if dir := os.Getenv(marker); dir != "" {
		if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size="+size); err != nil {
			t.Skipf("cannot mount: %v", err)
		}
		body(t, dir)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"="+t.TempDir())
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if _, failed := err.(*exec.ExitError); err != nil && !failed {
		t.Skipf("no private mount namespace here: %v", err)
	}
	t.Logf("%s", out)
	if err != nil {
		t.Fail()
	}
}

// Fill writes to path until the filesystem is full, less free bytes.
func Fill(t *testing.T, path string, free int64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	block := make([]byte, 4096)
	for err == nil {
		_, err = f.Write(block)
	}
	info, _ := f.Stat()
	if err := f.Truncate(max(info.Size()-free, 0)); err != nil {
		t.Fatal(err)
	}
}
