package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/smalldisk"
)

const binName = "warnhack-server-agent-linux-amd64"

func script(version string) string {
	return fmt.Sprintf("#!/bin/sh\necho \"warnhack-agent %s (/)\"\n", version)
}

// serve publishes body as the binary, with sum (or its real checksum).
func serve(t *testing.T, body, sum string) {
	t.Helper()
	if sum == "" {
		h := sha256.Sum256([]byte(body))
		sum = hex.EncodeToString(h[:])
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/checksums.txt" {
			fmt.Fprintf(w, "%s  other\n%s  %s\n", sum[:60]+"0000", sum, binName)
			return
		}
		fmt.Fprint(w, body)
	}))
	old := downloadURL
	downloadURL = srv.URL
	t.Cleanup(func() { srv.Close(); downloadURL = old })
}

func installed(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(p, []byte(script("1.0.0")), 0755); err != nil {
		t.Fatal(err)
	}
	return p
}

func content(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdateInstallsAndRollsBack(t *testing.T) {
	p := installed(t)
	serve(t, script("2.0.0"), "")
	if err := downloadAndReplace(p, downloadURL+"/"+binName, binName, "2.0.0", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if content(t, p) != script("2.0.0") || content(t, backupPath(p)) != script("1.0.0") {
		t.Fatal("new binary not installed, or old one not kept")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".warnhack-agent-update-*")); len(left) > 0 {
		t.Fatalf("temp files left behind: %v", left)
	}

	if countStart(p, "1.0.0") {
		t.Fatal("a different version must not count against the trial")
	}
	for i := 1; i <= maxTrialStarts; i++ {
		if !countStart(p, "2.0.0") {
			t.Fatalf("start %d not counted", i)
		}
	}
	if tr, _ := readTrial(p); tr.Starts != maxTrialStarts {
		t.Fatalf("starts = %d", tr.Starts)
	}
	if err := rollback(p); err != nil {
		t.Fatal(err)
	}
	if content(t, p) != script("1.0.0") {
		t.Fatal("old binary not restored")
	}
	if !rejected(p, "2.0.0") || rejected(p, "2.0.1") {
		t.Fatal("only the rolled-back version must be skipped")
	}
	if countStart(p, "2.0.0") {
		t.Fatal("a finished trial must not count starts")
	}
	_ = writeTrial(p, trial{Version: "2.0.0", Rejected: time.Now().Add(-rejectedFor - time.Minute)})
	if rejected(p, "2.0.0") {
		t.Fatal("a rejection must expire")
	}
}

func TestUpdateRefusesBadDownloads(t *testing.T) {
	cases := map[string]struct{ body, sum string }{
		"wrong checksum":  {script("2.0.0"), fmt.Sprintf("%064d", 7)},
		"wrong version":   {script("1.9.0"), ""},
		"does not run":    {"#!/bin/sh\nexit 3\n", ""},
		"not executable":  {"\x7fELF garbage", ""},
		"version is part": {script("2.0.01"), ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := installed(t)
			serve(t, c.body, c.sum)
			if err := downloadAndReplace(p, downloadURL+"/"+binName, binName, "2.0.0", func() error { return nil }); err == nil {
				t.Fatal("bad download was installed")
			}
			if content(t, p) != script("1.0.0") {
				t.Fatal("installed binary was changed")
			}
			if _, ok := readTrial(p); ok {
				t.Fatal("trial started without an update")
			}
		})
	}
}

// Room for the download but not for anything else used to end with a cut-off
// binary in place, and an agent that did not survive its next restart.
func TestUpdateOnAnAlmostFullDisk(t *testing.T) {
	const size = 256 << 10
	smalldisk.Run(t, "1m", func(t *testing.T, dir string) {
		// `sudo install`, as the agent gets it when it runs as root.
		bin := t.TempDir()
		_ = os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nshift\nexec \"$@\"\n"), 0755)
		t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

		pad := func(v string) string { return script(v) + "exit 0\n" + strings.Repeat("#", size) }
		p := filepath.Join(dir, "agent")
		if err := os.WriteFile(p, []byte(pad("1.0.0")), 0755); err != nil {
			t.Fatal(err)
		}
		for name, free := range map[string]int64{"no room": size / 2, "room for the download only": size + size/2} {
			serve(t, pad("2.0.0"), "")
			smalldisk.Fill(t, filepath.Join(dir, "big"), free)
			running, _ := os.Open(p) // the running agent keeps its blocks in use
			err := downloadAndReplace(p, downloadURL+"/"+binName, binName, "2.0.0", func() error { return nil })
			running.Close()
			got := content(t, p)
			if err != nil && got != pad("1.0.0") || err == nil && got != pad("2.0.0") {
				t.Fatalf("%s: the installed binary is damaged (%d bytes): %v", name, len(got), err)
			}
			if free > size && err != nil {
				t.Errorf("%s: %v", name, err)
			}
			_ = os.Remove(filepath.Join(dir, "big"))
			_ = os.WriteFile(p+"x", []byte(pad("1.0.0")), 0755)
			_ = os.Rename(p+"x", p)
			_ = os.Remove(backupPath(p))
			_ = os.Remove(trialPath(p))
		}
	})
}
