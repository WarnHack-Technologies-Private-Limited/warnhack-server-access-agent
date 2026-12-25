package main

import (
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/smalldisk"
)

func TestRotateLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	out.WriteString("0123456789")

	if ok, _ := rotateLog(path, out, 10); ok {
		t.Fatal("rotated a log within its limit")
	}
	if ok, _ := rotateLog(path, os.Stderr, 4); ok {
		t.Fatal("rotated a file this process does not write to")
	}
	if ok, err := rotateLog(path, out, 4); !ok || err != nil {
		t.Fatalf("not rotated: %v", err)
	}
	out.WriteString("new")
	if b, _ := os.ReadFile(path + ".1"); string(b) != "6789" {
		t.Fatalf("previous log %q", b)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatalf("log after rotation %q", b)
	}
}

func TestIsAgentProcess(t *testing.T) {
	other := osexec.Command("sleep", "30")
	agent := osexec.Command("sleep", "30")
	agent.Args[0] = "/usr/local/bin/warnhack-server-agent"
	for _, c := range []*osexec.Cmd{other, agent} {
		if err := c.Start(); err != nil {
			t.Skip(err)
		}
		defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
		// Start returns while the kernel is still setting up the new command line.
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if raw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", c.Process.Pid)); strings.HasSuffix(string(raw), "\x0030\x00") {
				break
			}
		}
	}
	if isAgentProcess(other.Process.Pid) {
		t.Error("an unrelated program holding the old PID blocks the agent")
	}
	if !isAgentProcess(agent.Process.Pid) {
		t.Error("a running agent was not recognised")
	}
	if isAgentProcess(os.Getpid()) || isAgentProcess(1<<30) {
		t.Error("own or dead PID counted as another agent")
	}
}

func TestRotateLogOnAFullDisk(t *testing.T) {
	smalldisk.Run(t, "256k", func(t *testing.T, dir string) {
		path := filepath.Join(dir, "a.log")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = f.Write(make([]byte, 100<<10))
		smalldisk.Fill(t, filepath.Join(dir, "big"), 0)
		if ok, err := rotateLog(path, f, 50<<10); !ok || err != nil {
			t.Fatalf("rotated=%v err=%v", ok, err)
		}
		if info, _ := os.Stat(path); info.Size() != 0 {
			t.Fatalf("the log still has %d bytes", info.Size())
		}
		if _, err := os.Stat(path + ".1"); err == nil {
			t.Fatal("half a copy was kept")
		}
	})
}

// The key for the deleted settings used to stay behind.
func TestUninstallRemovesTheConfigKey(t *testing.T) {
	if !slices.Contains(removePaths, config.KeyPath) {
		t.Errorf("%s is not removed", config.KeyPath)
	}
}
