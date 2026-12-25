package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"
)

// A signature that is still fresh enough to be accepted must not work twice.
func TestReplayRefusedWhileSignatureIsFresh(t *testing.T) {
	const key = "00112233445566778899aabbccddeeff"
	v, err := NewCommandVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	env := func(nonce string) *SignatureEnvelope {
		ts := time.Now().UnixMilli()
		raw, _ := hex.DecodeString(key)
		mac := hmac.New(sha256.New, raw)
		fmt.Fprintf(mac, "%d:%s:%s", ts, nonce, hex.EncodeToString([]byte("x")))
		return &SignatureEnvelope{Signature: hex.EncodeToString(mac.Sum(nil)), Timestamp: ts, Nonce: nonce}
	}

	// Captured just before the buckets swap, then replayed 160 seconds later.
	v.lastSwap = v.lastSwap.Add(-160 * time.Second)
	captured := env("captured")
	if err := v.VerifyFrame(captured, []byte("x")); err != nil {
		t.Fatal(err)
	}
	v.lastSwap = v.lastSwap.Add(-160 * time.Second)
	if err := v.VerifyFrame(env("other"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyFrame(captured, []byte("x")); err == nil {
		t.Fatal("a captured command was accepted a second time")
	}
}
