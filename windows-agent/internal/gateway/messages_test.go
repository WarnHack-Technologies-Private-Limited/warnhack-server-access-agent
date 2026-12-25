package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// ─── RDP_STATUS ────────────────────────────────────────────────────────────────

// The gateway's handler requires sessionId and state and drops anything else. Building
// a frame without them would produce a status the gateway silently discards, and the
// session service would wait out the pairing timeout instead of failing fast.
func TestEncodeRdpStatusRequiresSessionIDAndState(t *testing.T) {
	for _, s := range []RdpStatus{
		{State: StateStreaming},
		{SessionID: "s1"},
		{},
	} {
		if _, err := EncodeRdpStatus(s); err == nil {
			t.Errorf("EncodeRdpStatus(%+v) = nil error, want a refusal", s)
		}
	}
}

func TestEncodeRdpStatusProducesAnRdpStatusFrame(t *testing.T) {
	raw, err := EncodeRdpStatus(RdpStatus{
		SessionID:         "sess-9",
		State:             StateStreaming,
		Encoder:           "mediafoundation-h264",
		EncoderIsHardware: true,
		CaptureWidth:      1280,
		CaptureHeight:     1024,
		TargetFPS:         30,
		DisplayCount:      1,
	})
	if err != nil {
		t.Fatalf("EncodeRdpStatus: %v", err)
	}

	frame, err := Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if frame.Type != TypeRDPStatus {
		t.Errorf("type = 0x%02x, want 0x09", frame.Type)
	}
	if frame.ChannelID != ControlChannel {
		t.Errorf("channel = %d, want the control channel 0", frame.ChannelID)
	}

	// Assert the JSON field names, because the gateway reads them by name. A Go field
	// rename with a stale tag would compile and produce a status the gateway ignores.
	var out map[string]any
	if err := json.Unmarshal(frame.Payload, &out); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	for _, key := range []string{
		"sessionId", "state", "encoder", "encoderIsHardware",
		"captureWidth", "captureHeight", "targetFps", "displayCount",
	} {
		if _, ok := out[key]; !ok {
			t.Errorf("payload is missing the %q field", key)
		}
	}
	if out["state"] != StateStreaming {
		t.Errorf("state = %v, want %q", out["state"], StateStreaming)
	}
}

// The states are a closed set the gateway validates against.
func TestStateConstantValues(t *testing.T) {
	for name, got := range map[string]string{
		"joining": StateJoining, "streaming": StateStreaming,
		"failed": StateFailed, "ended": StateEnded,
	} {
		if got != name {
			t.Errorf("state constant for %q = %q", name, got)
		}
	}
}

// Empty optional fields must be omitted, not sent as zeros. A status carrying
// captureWidth: 0 would be recorded as a real measurement of zero.
func TestRdpStatusOmitsUnsetOptionalFields(t *testing.T) {
	raw, err := EncodeRdpStatus(RdpStatus{SessionID: "s", State: StateJoining})
	if err != nil {
		t.Fatalf("EncodeRdpStatus: %v", err)
	}
	frame, _ := Decode(raw)
	body := string(frame.Payload)
	for _, absent := range []string{"captureWidth", "encoder", "category", "detail", "displayCount"} {
		if strings.Contains(body, absent) {
			t.Errorf("payload should omit %q when unset, got %s", absent, body)
		}
	}
}

// ─── RDP_OFFER ─────────────────────────────────────────────────────────────────

func TestDecodeRdpOfferReadsTheBackendFieldNames(t *testing.T) {
	// Exactly the JSON tunnelManager.sendRdpOffer produces.
	payload := []byte(`{
		"sessionId":"sess-1",
		"relayToken":"rt-abc",
		"relayUrl":"wss://terminalapi.warnhack.com",
		"qualityPreset":"balanced",
		"windowsUsername":"Administrator",
		"windowsSecret":"p@ss",
		"expiresInSec":900
	}`)
	o, err := DecodeRdpOffer(payload)
	if err != nil {
		t.Fatalf("DecodeRdpOffer: %v", err)
	}
	if o.SessionID != "sess-1" || o.RelayToken != "rt-abc" || o.QualityPreset != "balanced" {
		t.Errorf("offer decoded wrong: %+v", o)
	}
	if o.WindowsUsername != "Administrator" {
		t.Errorf("windowsUsername = %q", o.WindowsUsername)
	}
	if string(o.WindowsSecret) != "p@ss" {
		t.Errorf("windowsSecret = %q, want p@ss", o.WindowsSecret)
	}
	if o.ExpiresInSec != 900 {
		t.Errorf("expiresInSec = %d", o.ExpiresInSec)
	}
}

// An offer missing what the agent needs to dial must be refused before anything is
// attempted, so the error names the field instead of surfacing as a dial failure
// against an empty URL.
func TestRdpOfferValidateRequiresDialableFields(t *testing.T) {
	full := func() RdpOffer {
		return RdpOffer{SessionID: "s", RelayToken: "t", RelayURL: "wss://r"}
	}
	complete := full()
	if err := complete.Validate(); err != nil {
		t.Fatalf("a complete offer was refused: %v", err)
	}

	noSession := full()
	noSession.SessionID = ""
	noToken := full()
	noToken.RelayToken = ""
	noURL := full()
	noURL.RelayURL = ""

	for _, o := range []RdpOffer{noSession, noToken, noURL} {
		if err := o.Validate(); err == nil {
			t.Errorf("Validate accepted an incomplete offer: %+v", o)
		}
	}
}

// An offer with no credential is legitimate — the host may already have an interactive
// session, so the credential may be absent.
func TestDecodeRdpOfferAcceptsAnAbsentCredential(t *testing.T) {
	o, err := DecodeRdpOffer([]byte(`{"sessionId":"s","relayToken":"t","relayUrl":"wss://r","expiresInSec":60}`))
	if err != nil {
		t.Fatalf("DecodeRdpOffer: %v", err)
	}
	if o.WindowsSecret != nil {
		t.Errorf("WindowsSecret = %v, want nil when the field is absent", o.WindowsSecret)
	}
	if o.WindowsUsername != "" {
		t.Errorf("WindowsUsername = %q, want empty", o.WindowsUsername)
	}
}

// ─── Secret ────────────────────────────────────────────────────────────────────

// The point of the Secret type: mutable memory that can actually be zeroed. A string
// field would satisfy every other test in this file while making it
// impossible to clear the secret.
func TestSecretIsClearable(t *testing.T) {
	o, err := DecodeRdpOffer([]byte(`{"sessionId":"s","relayToken":"t","relayUrl":"wss://r","windowsSecret":"hunter2"}`))
	if err != nil {
		t.Fatalf("DecodeRdpOffer: %v", err)
	}
	held := o.WindowsSecret // same backing array, not a copy
	o.WindowsSecret.Clear()

	if !bytes.Equal(held, make([]byte, len(held))) {
		t.Errorf("after Clear the bytes are %q, want zeroes", held)
	}
}

// Passwords contain backslashes, quotes and non-ASCII characters. Mangling them
// presents as a logon failure on the user's PC, which is a long way from the
// cause.
func TestSecretDecodesTheFullJSONEscapeSet(t *testing.T) {
	tests := []struct {
		name string
		json string
		want string
	}{
		{"plain", `"abc123"`, "abc123"},
		{"escaped quote", `"a\"b"`, `a"b`},
		{"backslash", `"a\\b"`, `a\b`},
		{"forward slash", `"a\/b"`, "a/b"},
		{"control characters", `"a\tb\nc\rd\be\ff"`, "a\tb\nc\rd\be\ff"},
		{"unicode escape", `"caf\u00e9"`, "café"},
		{"surrogate pair", `"\ud83d\ude00"`, "\U0001F600"},
		{"literal non-ascii", `"café"`, "café"},
		{"empty", `""`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s Secret
			if err := json.Unmarshal([]byte(tc.json), &s); err != nil {
				t.Fatalf("Unmarshal(%s): %v", tc.json, err)
			}
			if string(s) != tc.want {
				t.Errorf("got %q, want %q", string(s), tc.want)
			}
		})
	}
}

// Cross-check against encoding/json itself. The hand-written unescaper only has value
// if it agrees with the standard library on every input; where it disagrees, it is
// wrong.
func TestSecretUnescapingAgreesWithEncodingJSON(t *testing.T) {
	inputs := []string{
		"simple", `with "quotes"`, `back\slash`, "tab\there", "new\nline",
		"café ☕", "\U0001F600 emoji", "", " leading and trailing ",
		`{"looks":"like json"}`, "null", `\u0000 embedded nul`,
	}
	for _, in := range inputs {
		encoded, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal %q: %v", in, err)
		}

		var viaString string
		if err := json.Unmarshal(encoded, &viaString); err != nil {
			t.Fatalf("stdlib unmarshal %s: %v", encoded, err)
		}
		var viaSecret Secret
		if err := json.Unmarshal(encoded, &viaSecret); err != nil {
			t.Fatalf("Secret unmarshal %s: %v", encoded, err)
		}

		if string(viaSecret) != viaString {
			t.Errorf("input %q encoded as %s: Secret gave %q, encoding/json gave %q",
				in, encoded, string(viaSecret), viaString)
		}
	}
}

func TestSecretRejectsNonStrings(t *testing.T) {
	for _, in := range []string{`123`, `{"a":1}`, `[1,2]`, `true`, `"unterminated`} {
		var s Secret
		if err := json.Unmarshal([]byte(in), &s); err == nil {
			t.Errorf("Secret accepted %s", in)
		}
	}
}

func TestSecretNullDecodesToNil(t *testing.T) {
	var s Secret
	if err := json.Unmarshal([]byte("null"), &s); err != nil {
		t.Fatalf("Unmarshal null: %v", err)
	}
	if s != nil {
		t.Errorf("got %v, want nil", s)
	}
}

// One careless %v on a struct holding an offer would otherwise put the user's
// Windows password in a log file.
func TestSecretNeverFormatsItsValue(t *testing.T) {
	o := RdpOffer{SessionID: "s", WindowsSecret: Secret("hunter2")}

	for _, rendered := range []string{
		fmt.Sprintf("%v", o),
		fmt.Sprintf("%+v", o),
		fmt.Sprintf("%s", o.WindowsSecret),
		fmt.Sprintf("%v", o.WindowsSecret),
	} {
		if strings.Contains(rendered, "hunter2") {
			t.Errorf("formatting leaked the secret: %s", rendered)
		}
	}
}

// An empty secret renders as empty rather than "[redacted]", so a log line does not
// imply a credential was present when none was.
func TestEmptySecretRendersEmpty(t *testing.T) {
	if got := Secret(nil).String(); got != "" {
		t.Errorf("empty Secret rendered as %q, want empty", got)
	}
}
