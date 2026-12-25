package ssh

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/local-agent/internal/auth"
	gossh "golang.org/x/crypto/ssh"
)

func TestHostKeyCheck(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(key.Marshal())
	good := hex.EncodeToString(digest[:])
	for fp, accepted := range map[string]bool{
		good:                         true,
		strings.ToUpper(good):        true,
		gossh.FingerprintSHA256(key): true,
		"":                           true, // nothing to compare with
		strings.Repeat("0", 64):      false,
	} {
		check, err := buildHostKeyCallback(fp)
		if err != nil {
			t.Errorf("%q: %v", fp, err)
			continue
		}
		if err := check("", nil, key); (err == nil) != accepted {
			t.Errorf("%q: %v", fp, err)
		}
	}
}

// A fingerprint that could not be read used to switch the check off, and the
// password went to whoever answered.
func TestUnreadableFingerprintIsRefused(t *testing.T) {
	for _, fp := range []string{"x", "SHA256:", "SHA256:abc", strings.Repeat("0", 63), strings.Repeat("z", 64)} {
		cfg := &auth.SSHConfig{Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"}
		if _, err := Connect(cfg, fp, nil, nil); err != errNoFingerprint {
			t.Errorf("%q: %v", fp, err)
		}
	}
}
