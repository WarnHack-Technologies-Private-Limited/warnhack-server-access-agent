package relsig

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// testKey makes a throwaway key. No key is ever stored in the tests.
func testKey(t *testing.T) (public, secret string) {
	t.Helper()
	public, secret, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return public, secret
}

func listOf(version, name, content string) []byte {
	return fmt.Appendf(nil, "# warnhack-agents %s\n%x  %s\n", version, sha256.Sum256([]byte(content)), name)
}

func signed(t *testing.T, list []byte, secret string) []byte {
	t.Helper()
	signature, err := Sign(list, secret)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestVerify(t *testing.T) {
	public, secret := testKey(t)
	spare, spareSecret := testKey(t)
	list := listOf("4.38.0", "agent", "x")

	for name, key := range map[string]string{"first key": secret, "spare key": spareSecret} {
		release, err := Verify(list, signed(t, list, key), []string{public, spare})
		if err != nil || release.Version != "4.38.0" || len(release.Files["agent"]) != 64 {
			t.Errorf("%s: %+v, %v", name, release, err)
		}
	}
}

func TestVerifyRefuses(t *testing.T) {
	public, secret := testKey(t)
	other, otherSecret := testKey(t)
	list := listOf("4.38.0", "agent", "x")
	good := signed(t, list, secret)

	edit := func(change func(raw []byte)) []byte {
		lines := strings.Split(string(good), "\n")
		raw, _ := base64.StdEncoding.DecodeString(lines[1])
		change(raw)
		lines[1] = base64.StdEncoding.EncodeToString(raw)
		return []byte(strings.Join(lines, "\n"))
	}
	// The key of somebody else under the ID of ours.
	pub, _ := base64.StdEncoding.DecodeString(public)
	forged := edit(func(raw []byte) {
		theirs, _ := decodeLine(string(signed(t, list, otherSecret)), 2)
		copy(raw, theirs)
		copy(raw[2:10], pub[2:10])
	})

	for name, c := range map[string]struct {
		list, signature []byte
		keys            []string
	}{
		"another version":     {listOf("4.39.0", "agent", "x"), good, []string{public}},
		"another program":     {listOf("4.38.0", "agent", "y"), good, []string{public}},
		"one more line":       {append(slices.Clone(list), "\n"...), good, []string{public}},
		"unknown key":         {list, signed(t, list, otherSecret), []string{public}},
		"key ID of ours":      {list, forged, []string{public}},
		"changed signature":   {list, edit(func(raw []byte) { raw[20] ^= 1 }), []string{public}},
		"raw instead of hash": {list, edit(func(raw []byte) { raw[1] = 'd' }), []string{public}},
		"no signature":        {list, nil, []string{public}},
		"an error page":       {list, []byte("<html>\n<body>Not found</body>\n</html>"), []string{public}},
		"cut off":             {list, good[:60], []string{public}},
		"damaged own key":     {list, good, []string{public[:20], "", other}},
	} {
		if _, err := Verify(c.list, c.signature, c.keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// A program without keys has to refuse everything, not skip the check.
	if _, err := Verify(list, good, nil); !errors.Is(err, ErrNoKeys) {
		t.Errorf("without keys: %v", err)
	}
}

func TestSignNeedsAVersion(t *testing.T) {
	_, secret := testKey(t)
	for _, list := range []string{"", "# warnhack-agents dev\n", "# warnhack-agents 4.38.0-rc1\n", "abc  agent\n", "\n# warnhack-agents 4.38.0\n"} {
		if _, err := Sign([]byte(list), secret); err == nil {
			t.Errorf("%q was signed", list)
		}
	}
}

func TestSignDoesNotTellTheKey(t *testing.T) {
	public, secret := testKey(t)
	body := strings.Split(secret, "\n")[1]
	raw, _ := base64.StdEncoding.DecodeString(body)
	raw[len(raw)-1] ^= 1
	for _, key := range []string{"", public, body, "x\n" + body[:80], "x\n" + base64.StdEncoding.EncodeToString(raw)} {
		_, err := Sign(listOf("4.38.0", "agent", "x"), key)
		if err == nil {
			t.Error("a key that is not whole was used")
		} else if key != "" && strings.Contains(err.Error(), key) {
			t.Error("the error contains the key")
		}
	}
}

func TestVerifyFile(t *testing.T) {
	public, secret := testKey(t)
	dir := t.TempDir()
	write := func(name string, content []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), content, 0644); err != nil {
			t.Fatal(err)
		}
	}
	list := listOf("4.38.0", "agent", "x")
	program := filepath.Join(dir, "agent")
	write("agent", []byte("x"))
	write("renamed", []byte("x"))
	write(ListName, list)

	if _, err := VerifyFile(program, []string{public}); err == nil {
		t.Error("accepted without a signature")
	}
	write(SignatureName, signed(t, list, secret))
	if release, err := VerifyFile(program, []string{public}); err != nil || release.Version != "4.38.0" {
		t.Errorf("%+v, %v", release, err)
	}
	t.Chdir(dir)
	if _, err := VerifyFile("agent", []string{public}); err != nil {
		t.Errorf("in the same folder: %v", err)
	}
	if _, err := VerifyFile(filepath.Join(dir, "renamed"), []string{public}); err == nil {
		t.Error("accepted a name that is not in the list")
	}
	write("agent", []byte("y"))
	if _, err := VerifyFile(program, []string{public}); err == nil {
		t.Error("accepted a changed program")
	}
}

// A key with a typing error would only be noticed when the agents need it.
func TestKeysCanBeRead(t *testing.T) {
	seen := map[string]bool{}
	for _, key := range Keys {
		id, _, err := parseKey(key)
		if err != nil || seen[id] {
			t.Errorf("%s: twice, or %v", key, err)
		}
		seen[id] = true
	}
}
