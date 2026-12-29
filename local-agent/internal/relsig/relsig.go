// Package relsig checks who published a release.
//
// A release has a list with the SHA-256 checksums of its programs and, in the
// first line, its version. The list is signed with Ed25519 in the format of
// minisign (https://jedisct1.github.io/minisign/), so that anybody can check it
// with that program too. The version is part of what is signed: an old release
// cannot be passed off as a new one.
//
// The server agent and the local agent have the same copy of this package.
package relsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/blake2b"
)

const (
	// ListName is the file with the checksums, SignatureName the one that signs it.
	ListName      = "checksums.txt"
	SignatureName = ListName + ".minisig"

	keyAlgorithm = "Ed"
	// hashed is an Ed25519 signature of the BLAKE2b-512 hash of the file.
	hashed = "ED"

	idSize = 8
	// maxFile is far more than a list or a signature ever needs.
	maxFile = 1 << 20
)

var (
	// ErrNoKeys means that this program was built without a key. It must never
	// be read as "nothing to check".
	ErrNoKeys = errors.New("this program was built without a key to check releases with")

	header   = regexp.MustCompile(`^# warnhack-agents (\d+\.\d+\.\d+)$`)
	checksum = regexp.MustCompile(`^([0-9a-f]{64}) [ *]([\w.-]+)$`)
)

// Release is what a signed list says.
type Release struct {
	Version string
	// Files has the SHA-256 checksum of each program, in hexadecimal.
	Files map[string]string
}

// Verify checks the signature of a list with any of the keys, and only then
// reads the list.
func Verify(list, signature []byte, keys []string) (Release, error) {
	if len(keys) == 0 {
		return Release{}, ErrNoKeys
	}
	raw, err := decodeLine(string(signature), 2)
	if err != nil || len(raw) != 2+idSize+ed25519.SignatureSize || string(raw[:2]) != hashed {
		return Release{}, errors.New("the signature is not one we can read")
	}
	hash := blake2b.Sum512(list)
	for _, key := range keys {
		id, public, err := parseKey(key)
		if err != nil || id != string(raw[2:2+idSize]) {
			continue
		}
		if !ed25519.Verify(public, hash[:], raw[2+idSize:]) {
			return Release{}, errors.New("the signature is wrong")
		}
		return parseList(list)
	}
	return Release{}, errors.New("signed with a key this program does not trust")
}

// VerifyFile checks a downloaded program with the list and the signature that
// lie next to it.
func VerifyFile(path string, keys []string) (Release, error) {
	dir, name := filepath.Split(path)
	list, err := readFile(dir + ListName)
	if err != nil {
		return Release{}, err
	}
	signature, err := readFile(dir + SignatureName)
	if err != nil {
		return Release{}, err
	}
	release, err := Verify(list, signature, keys)
	if err != nil {
		return Release{}, err
	}
	want, ok := release.Files[name]
	if !ok {
		return Release{}, fmt.Errorf("%s is not in the signed list. Keep the name it was published with", name)
	}
	got, err := fileChecksum(path)
	if err != nil {
		return Release{}, err
	}
	if got != want {
		return Release{}, fmt.Errorf("%s is not the published file: its checksum is %s, signed is %s", name, got, want)
	}
	return release, nil
}

func parseList(list []byte) (Release, error) {
	lines := strings.Split(strings.TrimSuffix(string(list), "\n"), "\n")
	m := header.FindStringSubmatch(lines[0])
	if m == nil {
		return Release{}, errors.New("the list does not begin with a release version")
	}
	release := Release{Version: m[1], Files: map[string]string{}}
	for _, line := range lines[1:] {
		// Other lines are left alone: a later release may have more to say, and
		// agents that do not understand it still have to be able to install it.
		if f := checksum.FindStringSubmatch(line); f != nil {
			release.Files[f[2]] = f[1]
		}
	}
	return release, nil
}

// parseKey splits a public key into its ID and the key itself.
func parseKey(key string) (string, ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 2+idSize+ed25519.PublicKeySize || string(raw[:2]) != keyAlgorithm {
		return "", nil, errors.New("not an Ed25519 public key of minisign")
	}
	return string(raw[2 : 2+idSize]), raw[2+idSize:], nil
}

// decodeLine reads the base64 in line n of a file of minisign, counted from 1.
func decodeLine(text string, n int) ([]byte, error) {
	lines := strings.Split(text, "\n")
	if len(lines) < n {
		return nil, errors.New("too short")
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(lines[n-1]))
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxFile))
}

func fileChecksum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
