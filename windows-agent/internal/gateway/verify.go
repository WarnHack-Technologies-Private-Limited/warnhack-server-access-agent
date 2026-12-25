package gateway

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// SignatureEnvelope is the JSON header prepended to a signed frame.
//
// Produced by createSignedEnvelope in the WarnHack backend.
type SignatureEnvelope struct {
	Signature string `json:"signature"`
	Timestamp int64  `json:"timestamp"` // Unix milliseconds
	Nonce     string `json:"nonce"`
}

// MaxSignatureAge bounds how stale a signed frame may be.
//
// Matches server-agent's CommandVerifier. The window has to be wide enough to
// absorb clock skew between the gateway and a PC that may have no NTP, and
// narrow enough that a captured frame stops being useful quickly.
const MaxSignatureAge = 5 * time.Minute

// maxNonceEntries forces a bucket rotation if a flood arrives before the timed one is
// due.
//
// The engineering standard is that security state does not live in an unbounded
// in-memory collection. The two-bucket rotation below already bounds this by time, but
// time is not a bound against a sender that can produce nonces faster than the clock
// advances, and this agent has no Redis to defer to — it runs on the user's Windows
// PC. So there is a hard ceiling as well.
const maxNonceEntries = 4096

var (
	ErrSignedFrameTooShort = errors.New("signed frame too short")
	ErrSignedFrameHeader   = errors.New("signed frame header truncated")
	ErrSignatureStale      = errors.New("signed frame is outside the freshness window")
	ErrNonceReplay         = errors.New("signed frame nonce has already been used")
	ErrSignatureMismatch   = errors.New("signed frame signature does not match")
	ErrNoSigningKey        = errors.New("no command signing key: cannot verify gateway frames")
)

// maxSigHeaderLen bounds the JSON envelope.
//
// The envelope is a signature, a millisecond timestamp and a UUID — under 200 bytes in
// practice. Bounding it means a corrupt four-byte length prefix cannot steer the parse
// into an enormous allocation before a single byte has been authenticated.
const maxSigHeaderLen = 4096

// ParseSignedFrame splits the signed wrapper into its envelope and inner frame.
//
// Layout, from tunnelManager.wrapSignedFrame:
//
//	[4 bytes BE: sig header len][sig header JSON][original frame]
func ParseSignedFrame(data []byte) (*SignatureEnvelope, []byte, error) {
	if len(data) < 4 {
		return nil, nil, ErrSignedFrameTooShort
	}
	sigHeaderLen := int(binary.BigEndian.Uint32(data[0:4]))
	if sigHeaderLen <= 0 || sigHeaderLen > maxSigHeaderLen {
		return nil, nil, fmt.Errorf("%w: declared %d bytes", ErrSignedFrameHeader, sigHeaderLen)
	}
	if len(data) < 4+sigHeaderLen {
		return nil, nil, ErrSignedFrameHeader
	}

	var envelope SignatureEnvelope
	if err := json.Unmarshal(data[4:4+sigHeaderLen], &envelope); err != nil {
		return nil, nil, fmt.Errorf("invalid signature header: %w", err)
	}
	if envelope.Signature == "" || envelope.Nonce == "" {
		return nil, nil, errors.New("signature header is missing signature or nonce")
	}
	return &envelope, data[4+sigHeaderLen:], nil
}

// Verifier checks gateway frame signatures.
//
// Safe for concurrent use: the read pump verifies, and tests exercise it in parallel.
type Verifier struct {
	mu       sync.Mutex
	key      []byte
	maxAge   time.Duration
	current  map[string]int64
	previous map[string]int64
	lastSwap time.Time

	// now is injectable so the freshness window can be tested without sleeping.
	now func() time.Time
}

// NewVerifier builds a verifier from the hex-encoded per-agent signing key shared at
// registration.
func NewVerifier(keyHex string) (*Verifier, error) {
	if keyHex == "" {
		return nil, ErrNoSigningKey
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid signing key hex: %w", err)
	}
	if len(key) == 0 {
		return nil, ErrNoSigningKey
	}
	return &Verifier{
		key:      key,
		maxAge:   MaxSignatureAge,
		current:  make(map[string]int64),
		previous: make(map[string]int64),
		lastSwap: time.Now(),
		now:      time.Now,
	}, nil
}

// Verify authenticates an envelope against the inner frame bytes.
//
// The signed message is "<timestamp>:<nonce>:<hex of the inner frame>", matching
// signCommand in the WarnHack backend. The inner frame is the whole
// encoded gateway frame including its 9-byte header, not just the payload — signing
// only the payload would leave the type and channel id unauthenticated, so a
// man-in-the-middle could re-label a legitimate payload as a different frame type.
func (v *Verifier) Verify(envelope *SignatureEnvelope, innerFrame []byte) error {
	if envelope == nil {
		return errors.New("nil signature envelope")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	nowMs := v.now().UnixMilli()
	age := nowMs - envelope.Timestamp
	if age < 0 {
		age = -age
	}
	if time.Duration(age)*time.Millisecond > v.maxAge {
		return fmt.Errorf("%w: %v old (max %v)", ErrSignatureStale,
			time.Duration(age)*time.Millisecond, v.maxAge)
	}

	if _, seen := v.current[envelope.Nonce]; seen {
		return ErrNonceReplay
	}
	if _, seen := v.previous[envelope.Nonce]; seen {
		return ErrNonceReplay
	}

	message := fmt.Sprintf("%d:%s:%s", envelope.Timestamp, envelope.Nonce,
		hex.EncodeToString(innerFrame))

	mac := hmac.New(sha256.New, v.key)
	mac.Write([]byte(message))
	expected := hex.EncodeToString(mac.Sum(nil))

	// Constant-time compare. A byte-wise compare leaks how much of a forged signature
	// was correct, which is enough to construct one a byte at a time.
	if !hmac.Equal([]byte(envelope.Signature), []byte(expected)) {
		return ErrSignatureMismatch
	}

	// Recorded only after the signature checks out. Recording first would let an
	// attacker burn a nonce that the gateway is about to use legitimately, turning a
	// forgery attempt into a denial of a real session.
	v.current[envelope.Nonce] = nowMs
	v.rotateLocked()
	return nil
}

// rotateLocked ages out nonces. Caller holds mu.
func (v *Verifier) rotateLocked() {
	if time.Since(v.lastSwap) > v.maxAge/2 || len(v.current) >= maxNonceEntries {
		v.previous = v.current
		v.current = make(map[string]int64)
		v.lastSwap = time.Now()
	}
}

// VerifyAndDecode is the whole inbound path for a signed frame: split the wrapper,
// authenticate it, then decode the frame.
//
// Ordering matters and is the reason this is one function rather than three calls at
// each site. Decoding before verifying would run the frame parser, and then the JSON
// parser, over unauthenticated bytes; any bug in either becomes reachable by anyone
// who can reach the socket.
func (v *Verifier) VerifyAndDecode(data []byte) (*Frame, error) {
	envelope, innerFrame, err := ParseSignedFrame(data)
	if err != nil {
		return nil, err
	}
	if err := v.Verify(envelope, innerFrame); err != nil {
		return nil, err
	}
	return Decode(innerFrame)
}
