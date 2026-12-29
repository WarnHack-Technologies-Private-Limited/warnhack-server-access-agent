package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/relsig"
)

func TestSign(t *testing.T) {
	public, secret, err := relsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := relsig.GenerateKey()
	line := fmt.Sprintf("%x  warnhack-a\n", sha256.Sum256([]byte("a")))
	const head = "# warnhack-agents 4.38.0\n"

	for name, c := range map[string]struct {
		secret, list string
		keys         []string
		programs     []string
		ok           bool
	}{
		"good":                       {secret, head + line, []string{other, public}, []string{"a"}, true},
		"no secret":                  {"", head + line, []string{public}, []string{"a"}, false},
		"agents have no key":         {secret, head + line, nil, []string{"a"}, false},
		"agents have another key":    {secret, head + line, []string{other}, []string{"a"}, false},
		"no version":                 {secret, line, []string{public}, []string{"a"}, false},
		"program is not in the list": {secret, head + line, []string{public}, []string{"a", "b"}, false},
		"program is missing":         {secret, head + line, []string{public}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, relsig.ListName), []byte(c.list), 0644)
			for _, p := range c.programs {
				_ = os.WriteFile(filepath.Join(dir, "warnhack-"+p), []byte(p), 0755)
			}
			err := sign(dir, c.secret, c.keys)
			_, statErr := os.Stat(filepath.Join(dir, relsig.SignatureName))
			if (err == nil) != c.ok || (statErr == nil) != c.ok {
				t.Errorf("sign: %v, signature file: %v", err, statErr)
			}
		})
	}
}

func TestKeygenKeepsAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := keygen(path); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Errorf("mode %v", info.Mode())
	}
	if keygen(path) == nil {
		t.Error("an existing key was replaced")
	}
}
