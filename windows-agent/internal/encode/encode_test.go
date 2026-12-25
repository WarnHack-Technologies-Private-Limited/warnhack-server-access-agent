package encode

import (
	"testing"
	"time"
)

func TestConfigValidateDefaults(t *testing.T) {
	c := Config{Width: 1920, Height: 1080}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	if c.FPS != 30 {
		t.Errorf("FPS default = %d, want 30", c.FPS)
	}
	if c.Bitrate != DefaultBitrate {
		t.Errorf("Bitrate default = %d, want %d", c.Bitrate, DefaultBitrate)
	}
	if c.KeyframeInterval != DefaultKeyframeInterval {
		t.Errorf("KeyframeInterval default = %s, want %s", c.KeyframeInterval, DefaultKeyframeInterval)
	}
}

// Odd dimensions have no 4:2:0 representation. Some encoders pad silently, which shows up as a
// discoloured edge column rather than an error, so this must be rejected here.
func TestConfigValidateRejectsOddDimensions(t *testing.T) {
	for _, cfg := range []Config{
		{Width: 1919, Height: 1080},
		{Width: 1920, Height: 1079},
		{Width: 1921, Height: 1081},
	} {
		c := cfg
		if err := c.Validate(); err == nil {
			t.Errorf("Validate() accepted odd dimensions %dx%d", cfg.Width, cfg.Height)
		}
	}
}

func TestConfigValidateRejects(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{"zero dimensions", Config{}},
		{"negative width", Config{Width: -2, Height: 1080}},
		{"width over the limit", Config{Width: MaxDimension + 2, Height: 1080}},
		{"height over the limit", Config{Width: 1920, Height: MaxDimension + 2}},
		{"fps above range", Config{Width: 1920, Height: 1080, FPS: MaxFPS + 1}},
		{"fps below range", Config{Width: 1920, Height: 1080, FPS: -1}},
		{"bitrate too low", Config{Width: 1920, Height: 1080, Bitrate: MinBitrate - 1}},
		{"bitrate too high", Config{Width: 1920, Height: 1080, Bitrate: MaxBitrate + 1}},
		{"negative keyframe interval", Config{Width: 1920, Height: 1080, KeyframeInterval: -time.Second}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if err := cfg.Validate(); err == nil {
				t.Errorf("Validate() accepted %+v", tc.cfg)
			}
		})
	}
}

func TestConfigValidateAcceptsMeasuredHostResolution(t *testing.T) {
	// 1024x768 is what the test host's console surface actually reports; keep it passing so a
	// future bound does not exclude the one resolution the prototype measured on.
	c := Config{Width: 1024, Height: 768}
	if err := c.Validate(); err != nil {
		t.Errorf("Validate() rejected the measured host resolution: %v", err)
	}
}

func TestConfigGOPLength(t *testing.T) {
	tests := []struct {
		name     string
		fps      int
		interval time.Duration
		want     int
	}{
		{"2s at 30fps", 30, 2 * time.Second, 60},
		{"1s at 30fps", 30, time.Second, 30},
		{"2s at 60fps", 60, 2 * time.Second, 120},
		// Rounds up rather than truncating: a GOP of 0 means "infinite" to some encoders, the
		// opposite of what a sub-frame interval asked for.
		{"shorter than one frame floors at 1", 30, time.Millisecond, 1},
		{"zero interval floors at 1", 30, 0, 1},
		{"zero fps floors at 1", 0, 2 * time.Second, 1},
		{"non-integer rounds up", 30, 1500 * time.Millisecond, 45},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Config{FPS: tc.fps, KeyframeInterval: tc.interval}.GOPLength()
			if got != tc.want {
				t.Errorf("GOPLength() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestGOPLengthIsNeverZero(t *testing.T) {
	// An encoder reading 0 as "infinite keyframe interval" would leave a joining viewer with
	// nothing to decode, so no configuration may produce it.
	for fps := 0; fps <= MaxFPS; fps++ {
		for _, iv := range []time.Duration{0, time.Nanosecond, time.Millisecond, time.Second, time.Hour} {
			if got := (Config{FPS: fps, KeyframeInterval: iv}).GOPLength(); got < 1 {
				t.Fatalf("GOPLength(fps=%d interval=%s) = %d, must be at least 1", fps, iv, got)
			}
		}
	}
}

func TestPacketReleaseCalledOnceAndSafeOnZero(t *testing.T) {
	calls := 0
	p := NewPacket([]byte{0, 0, 0, 1}, true, time.Now(), time.Now(), 3, func() { calls++ })

	p.Release()
	p.Release()
	if calls != 1 {
		t.Errorf("release hook called %d times, want exactly 1", calls)
	}

	var zero Packet
	zero.Release() // must not panic
}

// CapturedAt must survive into the packet unchanged. Restamping it at encode time would hide the
// very latency the budget measures.
func TestNewPacketPreservesCaptureTime(t *testing.T) {
	captured := time.Now().Add(-40 * time.Millisecond)
	encoded := time.Now()
	p := NewPacket([]byte{1}, false, captured, encoded, 9, nil)

	if !p.CapturedAt.Equal(captured) {
		t.Errorf("CapturedAt = %s, want %s", p.CapturedAt, captured)
	}
	if !p.EncodedAt.Equal(encoded) {
		t.Errorf("EncodedAt = %s, want %s", p.EncodedAt, encoded)
	}
	if p.Sequence != 9 {
		t.Errorf("Sequence = %d, want 9", p.Sequence)
	}
	if p.Keyframe {
		t.Error("Keyframe = true, want false")
	}
}

func TestInfoString(t *testing.T) {
	if s := (Info{Name: "mediafoundation-h264", Codec: "h264"}).String(); s == "" {
		t.Error("Info.String() is empty")
	}
}
