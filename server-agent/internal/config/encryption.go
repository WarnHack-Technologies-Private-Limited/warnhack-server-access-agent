// The config file holds agentToken, commandSigningKey and other secrets, and is
// encrypted with AES-256-GCM.
//
// SECURITY: the key is a random one in another file on the same disk. So this
// helps when somebody gets a copy of the config file only. It does not help
// against root, or against a copy of the whole disk.

package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

// EncryptedConfig wraps the config JSON in an AES-256-GCM envelope.
type EncryptedConfig struct {
	Version    int    `json:"version"`    // Schema version for future migration
	Nonce      string `json:"nonce"`      // Base64-encoded GCM nonce
	Ciphertext string `json:"ciphertext"` // Base64-encoded encrypted config JSON
}

// configKeyPath is the path to the encryption key file.
// Created once on first encryption with restrictive permissions.
var configKeyPath = KeyPath

// KeyPath is where the key for the config file lies.
const KeyPath = "/etc/warnhack/config.key"

// getOrCreateKey loads or generates the AES-256 encryption key.
// The key is stored in a separate file with 0600 permissions.
func getOrCreateKey(keyPath string) ([]byte, error) {
	if data, err := os.ReadFile(keyPath); err == nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("decode config key: %w", err)
		}
		if len(decoded) == 32 {
			return decoded, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		// Out of file descriptors, for one. A new key would make the existing
		// config unreadable for good.
		return nil, fmt.Errorf("read config key: %w", err)
	}

	// Generate new 256-bit key
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate config key: %w", err)
	}

	dir := keyPath[:strings.LastIndex(keyPath, "/")]
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}

	encoded := base64.StdEncoding.EncodeToString(key)
	if err := writeFile(keyPath, []byte(encoded), 0600); err != nil {
		return nil, fmt.Errorf("write config key: %w", err)
	}

	return key, nil
}

// deriveKey creates a deterministic 256-bit key from the raw key + config path.
// This binds the encryption to the specific config file location.
func deriveKey(rawKey []byte, configPath string) []byte {
	h := sha256.New()
	h.Write(rawKey)
	h.Write([]byte(configPath))
	return h.Sum(nil)
}

// encryptConfig encrypts the config JSON using AES-256-GCM.
func encryptConfig(plaintext []byte, configPath string) ([]byte, error) {
	rawKey, err := getOrCreateKey(configKeyPath)
	if err != nil {
		return nil, err
	}

	key := deriveKey(rawKey, configPath)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	envelope := EncryptedConfig{
		Version:    1,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}

	return json.MarshalIndent(envelope, "", "  ")
}

// decryptConfig decrypts an AES-256-GCM encrypted config.
func decryptConfig(envelopeData []byte, configPath string) ([]byte, error) {
	var envelope EncryptedConfig
	if err := json.Unmarshal(envelopeData, &envelope); err != nil {
		return nil, fmt.Errorf("parse encrypted config: %w", err)
	}

	if envelope.Version != 1 {
		return nil, fmt.Errorf("unsupported encrypted config version: %d", envelope.Version)
	}

	rawKey, err := getOrCreateKey(configKeyPath)
	if err != nil {
		return nil, err
	}

	key := deriveKey(rawKey, configPath)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt config: %w (wrong key or tampered data)", err)
	}

	return plaintext, nil
}

// isEncryptedConfig checks if the data looks like an encrypted config envelope.
func isEncryptedConfig(data []byte) bool {
	var probe struct {
		Version    int    `json:"version"`
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return false
	}
	return probe.Version > 0 && probe.Ciphertext != ""
}
