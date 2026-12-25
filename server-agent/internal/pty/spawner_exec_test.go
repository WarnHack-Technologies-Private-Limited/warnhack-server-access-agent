package pty

import (
	"strings"
	"testing"
	"time"
)

// A daemon left behind keeps the output pipes open. The command must still
// return, or its exec slot is lost until the agent restarts.
func TestExecReturnsWhenADaemonHoldsStdout(t *testing.T) {
	t.Parallel()
	s := NewSpawner("/bin/sh", 1, "", nil, nil)
	start := time.Now()
	r := s.ExecCommand("sleep 20 & echo started", "", 15*time.Second, nil)
	if took := time.Since(start); took > execOutputGrace+3*time.Second {
		t.Fatalf("took %v", took)
	}
	if r.ExitCode != 0 || r.TimedOut || strings.TrimSpace(string(r.Stdout)) != "started" {
		t.Fatalf("got %+v", r)
	}
}

func TestExecTimeoutWithEscapedChild(t *testing.T) {
	t.Parallel()
	s := NewSpawner("/bin/sh", 1, "", nil, nil)
	start := time.Now()
	r := s.ExecCommand("setsid sleep 20 & sleep 20", "", time.Second, nil)
	if took := time.Since(start); !r.TimedOut || took > execOutputGrace+4*time.Second {
		t.Fatalf("timedOut=%v after %v", r.TimedOut, took)
	}
}
