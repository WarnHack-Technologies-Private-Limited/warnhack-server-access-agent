package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// RDP status states, as the gateway's handler validates them.
//
// Closed set: tunnelManager's RDP_STATUS handler requires sessionId and state, and
// records encoder capability only when state is StateStreaming.
const (
	StateJoining   = "joining"
	StateStreaming = "streaming"
	StateFailed    = "failed"
	StateEnded     = "ended"
)

// RdpOffer is the RDP_OFFER payload: gateway → agent, JSON, signed.
//
// Field names match the WarnHack backend sendRdpOffer.
type RdpOffer struct {
	SessionID string `json:"sessionId"`

	// RelayToken is single-use, side-bound to "agent", and short-lived. It is a
	// credential: it goes in an Authorization header when dialling the relay and must
	// never be logged or placed in a URL.
	RelayToken string `json:"relayToken"`

	// RelayURL is a BASE url only — the agent appends /ws/rdp/<sessionId> and
	// ?side=agent itself. The gateway passes config.RDP_RELAY_PUBLIC_URL through
	// unmodified, so treating this as a complete dial target produces a 404 that looks
	// like a relay outage.
	RelayURL string `json:"relayUrl"`

	QualityPreset string `json:"qualityPreset"`

	WindowsUsername string `json:"windowsUsername,omitempty"`

	// ViewerName identifies the WarnHack user joining the session, e.g. "Alex Example
	// (alex@example.com)". It is shown to the person at the PC by the local status tray so they
	// know who is watching; it is not a credential and carries no authority.
	ViewerName string `json:"viewerName,omitempty"`

	// WindowsSecret is a mutable byte slice, never a string. It has
	// to be cleared within five seconds of session end, and a Go string
	// cannot be cleared at all: strings are immutable, so the bytes stay wherever the
	// runtime last put them until some later collection happens to overwrite that
	// memory. A process dump taken in between contains the password. See
	// internal/rdpsession.Credential, which makes the same choice for the same reason.
	WindowsSecret Secret `json:"windowsSecret,omitempty"`

	// ExpiresInSec counts down to the SESSION's authorization expiry, not the relay
	// token's much shorter TTL. Using it as a dial deadline would keep a doomed
	// connection attempt alive long past the point the token died.
	ExpiresInSec int `json:"expiresInSec"`
}

// Validate rejects an offer the agent cannot act on.
//
// Checked before anything is dialled so a malformed offer produces one clear failure
// naming the missing field, rather than a dial error against an empty URL.
func (o *RdpOffer) Validate() error {
	if o.SessionID == "" {
		return errors.New("rdp offer: sessionId is required")
	}
	if o.RelayToken == "" {
		return errors.New("rdp offer: relayToken is required")
	}
	if o.RelayURL == "" {
		return errors.New("rdp offer: relayUrl is required")
	}
	return nil
}

// RdpStatus is the RDP_STATUS payload: agent → gateway, JSON, unsigned.
//
// This is both the answer to an RDP_OFFER and the progress reports after it; there is
// no separate accept or decline frame. The gateway republishes each status on the
// Redis channel rdp:status so the session service fails fast instead of waiting out
// the relay pairing timeout — which is why a failure must be reported rather than
// merely logged locally.
type RdpStatus struct {
	SessionID string `json:"sessionId"`
	State     string `json:"state"`

	// Category is an RdpTerminationCategory, set when State is StateFailed.
	Category string `json:"category,omitempty"`

	// Detail is operator text. It must never carry a credential or a token: the
	// gateway logs and audit-records this field.
	Detail string `json:"detail,omitempty"`

	// Capability fields. The gateway records these onto the session only when State is
	// StateStreaming, so sending them earlier is harmless but pointless.
	Encoder           string `json:"encoder,omitempty"`
	EncoderIsHardware bool   `json:"encoderIsHardware,omitempty"`
	CaptureWidth      int    `json:"captureWidth,omitempty"`
	CaptureHeight     int    `json:"captureHeight,omitempty"`
	TargetFPS         int    `json:"targetFps,omitempty"`
	DisplayCount      int    `json:"displayCount,omitempty"`
}

// EncodeRdpStatus builds the RDP_STATUS frame.
func EncodeRdpStatus(s RdpStatus) ([]byte, error) {
	if s.SessionID == "" || s.State == "" {
		return nil, errors.New("rdp status requires both sessionId and state")
	}
	payload, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("marshal rdp status: %w", err)
	}
	return Encode(&Frame{Type: TypeRDPStatus, ChannelID: ControlChannel, Payload: payload})
}

// DecodeRdpOffer parses an RDP_OFFER payload.
//
// The caller should zero payload afterwards when the offer carried a secret; see
// Secret.Clear and the note on WindowsSecret. This function cannot do it, because the
// payload belongs to the caller and may be needed for signature verification.
func DecodeRdpOffer(payload []byte) (*RdpOffer, error) {
	var o RdpOffer
	if err := json.Unmarshal(payload, &o); err != nil {
		return nil, fmt.Errorf("parse rdp offer: %w", err)
	}
	if err := o.Validate(); err != nil {
		return nil, err
	}
	return &o, nil
}

// Secret is a JSON string decoded into mutable memory.
//
// json.Unmarshal into a string field would create an immutable copy of the password
// that can never be zeroed, defeating the promise one layer above where
// rdpsession.Credential carefully implements it. So this type decodes the JSON string
// escapes itself, straight into a byte slice, and never materialises a Go string.
type Secret []byte

// Clear zeroes the secret in place.
func (s Secret) Clear() {
	for i := range s {
		s[i] = 0
	}
}

// String deliberately hides the value.
//
// Without this, a %v or %+v on a struct containing a Secret prints the bytes, and one
// debug log line puts the password in a log file forever.
func (s Secret) String() string {
	if len(s) == 0 {
		return ""
	}
	return "[redacted]"
}

// UnmarshalJSON decodes a JSON string into bytes without building a string.
//
// Hand-written because encoding/json exposes no string unescaper. The escapes are the
// full JSON set rather than the few a password "probably" contains — a password with a
// backslash or a quote in it is entirely ordinary, and getting this wrong corrupts the
// credential in a way that presents as a logon failure on the user's PC.
func (s *Secret) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*s = nil
		return nil
	}
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errors.New("secret must be a JSON string")
	}
	body := data[1 : len(data)-1]

	out := make([]byte, 0, len(body))
	for i := 0; i < len(body); {
		c := body[i]
		if c != '\\' {
			out = append(out, c)
			i++
			continue
		}
		i++
		if i >= len(body) {
			return errors.New("secret: truncated escape sequence")
		}
		switch body[i] {
		case '"':
			out = append(out, '"')
			i++
		case '\\':
			out = append(out, '\\')
			i++
		case '/':
			out = append(out, '/')
			i++
		case 'b':
			out = append(out, '\b')
			i++
		case 'f':
			out = append(out, '\f')
			i++
		case 'n':
			out = append(out, '\n')
			i++
		case 'r':
			out = append(out, '\r')
			i++
		case 't':
			out = append(out, '\t')
			i++
		case 'u':
			r, consumed, err := decodeUnicodeEscape(body[i:])
			if err != nil {
				return err
			}
			out = utf8.AppendRune(out, r)
			i += consumed
		default:
			return fmt.Errorf("secret: unsupported escape \\%c", body[i])
		}
	}
	*s = out
	return nil
}

// decodeUnicodeEscape decodes a \uXXXX escape at the start of b, joining a surrogate
// pair when one follows. b starts at the 'u'. Returns the bytes consumed from b.
func decodeUnicodeEscape(b []byte) (rune, int, error) {
	if len(b) < 5 {
		return 0, 0, errors.New("secret: truncated \\u escape")
	}
	r1, err := hex4(b[1:5])
	if err != nil {
		return 0, 0, err
	}
	consumed := 5

	if utf16.IsSurrogate(rune(r1)) {
		// A lone high surrogate is not valid UTF-8. Look for the low half; if it is
		// absent, utf16.DecodeRune yields U+FFFD, which is the correct lossy answer
		// rather than an error — refusing the whole offer over one odd byte would be a
		// worse outcome than a mangled character in a password that will simply fail
		// to authenticate.
		if len(b) >= 11 && b[5] == '\\' && b[6] == 'u' {
			r2, err := hex4(b[7:11])
			if err == nil {
				if combined := utf16.DecodeRune(rune(r1), rune(r2)); combined != utf8.RuneError {
					return combined, 11, nil
				}
			}
		}
		return utf8.RuneError, consumed, nil
	}
	return rune(r1), consumed, nil
}

func hex4(b []byte) (uint16, error) {
	if len(b) < 4 {
		return 0, errors.New("secret: truncated \\u escape")
	}
	var v uint16
	for _, c := range b[:4] {
		var d uint16
		switch {
		case c >= '0' && c <= '9':
			d = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint16(c-'A') + 10
		default:
			return 0, fmt.Errorf("secret: invalid hex digit %q in \\u escape", c)
		}
		v = v<<4 | d
	}
	return v, nil
}
