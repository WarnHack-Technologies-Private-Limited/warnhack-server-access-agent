// Commands from the gateway carry a signature made with a key only this agent and
// the gateway know. Somebody who can send to the agent, or who can change the
// gateway's database, but does not have the key, cannot give it commands. The
// gateway itself holds the keys of all agents.

package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"time"
)

// SignatureEnvelope is the JSON header prepended to signed frames.
type SignatureEnvelope struct {
	Signature string `json:"signature"`
	Timestamp int64  `json:"timestamp"` // Unix ms
	Nonce     string `json:"nonce"`
}

// CommandVerifier validates command signatures from the gateway.
type CommandVerifier struct {
	signingKey     []byte
	currentNonces  map[string]int64
	previousNonces map[string]int64
	maxAge         time.Duration
	lastSwap       time.Time
}

// NewCommandVerifier creates a verifier with the given HMAC key.
func NewCommandVerifier(keyHex string) (*CommandVerifier, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid signing key hex: %w", err)
	}

	return &CommandVerifier{
		signingKey:     key,
		currentNonces:  make(map[string]int64),
		previousNonces: make(map[string]int64),
		maxAge:         5 * time.Minute, // Commands older than 5 min are rejected
		lastSwap:       time.Now(),
	}, nil
}

// RefuseAll is a verifier that no signature satisfies.
func RefuseAll() *CommandVerifier {
	v, _ := NewCommandVerifier("")
	v.signingKey = make([]byte, sha256.Size)
	_, _ = rand.Read(v.signingKey) // never fails, see crypto/rand
	return v
}

// VerifyFrame verifies a signed frame envelope.
// Returns the inner frame payload if valid, error otherwise.
//
// SECURITY: Checks:
//  1. Signature matches HMAC-SHA256(key, timestamp:nonce:payload_hex)
//  2. Timestamp is within acceptable window (prevents replay)
//  3. Nonce has not been seen before (prevents replay)
func (v *CommandVerifier) VerifyFrame(envelope *SignatureEnvelope, framePayload []byte) error {
	// Check timestamp freshness
	now := time.Now().UnixMilli()
	age := time.Duration(math.Abs(float64(now-envelope.Timestamp))) * time.Millisecond
	if age > v.maxAge {
		return fmt.Errorf("command too old: %v (max %v)", age, v.maxAge)
	}

	// Check nonce uniqueness in both buckets
	if _, seen := v.currentNonces[envelope.Nonce]; seen {
		return fmt.Errorf("nonce replay detected: %s", envelope.Nonce)
	}
	if _, seen := v.previousNonces[envelope.Nonce]; seen {
		return fmt.Errorf("nonce replay detected: %s", envelope.Nonce)
	}

	// Compute expected signature
	payloadHex := hex.EncodeToString(framePayload)
	message := fmt.Sprintf("%d:%s:%s", envelope.Timestamp, envelope.Nonce, payloadHex)

	mac := hmac.New(sha256.New, v.signingKey)
	mac.Write([]byte(message))
	expected := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(envelope.Signature), []byte(expected)) {
		return fmt.Errorf("signature mismatch")
	}

	// Record nonce in current bucket
	v.currentNonces[envelope.Nonce] = now

	// A signature is accepted from maxAge before its timestamp to maxAge after,
	// so a nonce must be remembered for twice that before its bucket is dropped.
	if time.Since(v.lastSwap) > 2*v.maxAge {
		v.previousNonces = v.currentNonces
		v.currentNonces = make(map[string]int64)
		v.lastSwap = time.Now()
		slog.Debug("Nonce bucket swap", "previousSize", len(v.previousNonces))
	}

	return nil
}

// ParseSignedFrame extracts the signature envelope and inner frame from a signed message.
// Format: [4 bytes: sig header len][sig header JSON][original frame]
func ParseSignedFrame(data []byte) (*SignatureEnvelope, []byte, error) {
	if len(data) < 4 {
		return nil, nil, fmt.Errorf("signed frame too short")
	}

	sigHeaderLen := int(data[0])<<24 | int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) < 4+sigHeaderLen {
		return nil, nil, fmt.Errorf("signed frame header truncated")
	}

	var envelope SignatureEnvelope
	if err := json.Unmarshal(data[4:4+sigHeaderLen], &envelope); err != nil {
		return nil, nil, fmt.Errorf("invalid signature header: %w", err)
	}

	innerFrame := data[4+sigHeaderLen:]
	return &envelope, innerFrame, nil
}
