package relsig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// The agents never sign. This is for cmd/release-sign and the tests.

// Layout of a secret key file of minisign without a password: algorithm, no key
// derivation, checksum algorithm, 48 unused bytes, key ID, key, checksum.
const (
	secretHead   = keyAlgorithm + "\x00\x00" + "B2"
	secretUnused = 32 + 8 + 8
	secretSize   = len(secretHead) + secretUnused + idSize + ed25519.PrivateKeySize + blake2b.Size256
)

// GenerateKey makes a key pair: the public key as it goes into Keys, and the
// content of the secret key file, which is the same as from `minisign -G -E -W`.
func GenerateKey() (public, secretFile string, err error) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", err
	}
	id := make([]byte, idSize)
	if _, err := rand.Read(id); err != nil {
		return "", "", err
	}
	public = base64.StdEncoding.EncodeToString(append(append([]byte(keyAlgorithm), id...), pub...))
	raw := append([]byte(secretHead), make([]byte, secretUnused)...)
	raw = append(append(raw, id...), private...)
	raw = append(raw, secretChecksum(id, private)...)
	return public, "untrusted comment: minisign secret key\n" + base64.StdEncoding.EncodeToString(raw) + "\n", nil
}

// Sign returns the signature file for a list of a release. It takes the content
// of a secret key file. Errors never contain any of it.
func Sign(list []byte, secretFile string) ([]byte, error) {
	release, err := parseList(list)
	if err != nil {
		return nil, err
	}
	raw, err := decodeLine(secretFile, 2)
	if err != nil || len(raw) != secretSize || string(raw[:len(secretHead)]) != secretHead {
		return nil, errors.New("not an Ed25519 secret key file of minisign without a password")
	}
	rest := raw[len(secretHead)+secretUnused:]
	id, private := rest[:idSize], ed25519.PrivateKey(rest[idSize:idSize+ed25519.PrivateKeySize])
	if string(secretChecksum(id, private)) != string(rest[idSize+ed25519.PrivateKeySize:]) {
		return nil, errors.New("the secret key is damaged")
	}

	hash := blake2b.Sum512(list)
	signature := ed25519.Sign(private, hash[:])
	comment := "warnhack-agents " + release.Version
	whole := ed25519.Sign(private, append(signature[:len(signature):len(signature)], comment...))
	return fmt.Appendf(nil, "untrusted comment: signature of %s\n%s\ntrusted comment: %s\n%s\n",
		ListName,
		base64.StdEncoding.EncodeToString(append(append([]byte(hashed), id...), signature...)),
		comment,
		base64.StdEncoding.EncodeToString(whole)), nil
}

func secretChecksum(id []byte, private ed25519.PrivateKey) []byte {
	sum := blake2b.Sum256(append(append([]byte(keyAlgorithm), id...), private...))
	return sum[:]
}
