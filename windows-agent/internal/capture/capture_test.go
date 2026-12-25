package capture

import (
	"testing"
	"time"
)

func TestConfigValidateDefaults(t *testing.T) {
	var c Config
	if err := c.Validate(); err != nil {
		t.Fatalf("zero config should validate with defaults: %v", err)
	}
	if c.FPS != 30 {
		t.Errorf("FPS default = %d, want 30", c.FPS)
	}
	if c.IdleTimeout != DefaultIdleTimeout {
		t.Errorf("IdleTimeout default = %s, want %s", c.IdleTimeout, DefaultIdleTimeout)
	}
}

func TestConfigValidateRejects(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{"negative output", Config{Output: -1}},
		{"fps below range", Config{FPS: -5}},
		{"fps above range", Config{FPS: MaxFPS + 1}},
		{"negative idle timeout", Config{IdleTimeout: -time.Second}},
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

func TestConfigFrameInterval(t *testing.T) {
	tests := []struct {
		fps  int
		want time.Duration
	}{
		{30, 33333333 * time.Nanosecond},
		{60, 16666666 * time.Nanosecond},
		{1, time.Second},
		{0, 0},
	}
	for _, tc := range tests {
		got := Config{FPS: tc.fps}.FrameInterval()
		if got != tc.want {
			t.Errorf("FrameInterval(fps=%d) = %s, want %s", tc.fps, got, tc.want)
		}
	}
}

// A padded stride is the case most likely to be got wrong, and it produces a sheared image
// rather than an error, so it is worth pinning down explicitly.
func TestFrameValidatePaddedStride(t *testing.T) {
	const w, h = 1366, 768
	stride := 5504 // 1366*4 = 5464, padded up to a 128-byte boundary
	// The final row needs only its image data, not its padding.
	buf := make([]byte, (h-1)*stride+w*4)
	f := Frame{Pixels: buf, Width: w, Height: h, Stride: stride}
	if err := f.Validate(); err != nil {
		t.Fatalf("a padded stride with a short final row should validate: %v", err)
	}
}

func TestFrameValidateRejects(t *testing.T) {
	tests := []struct {
		name  string
		frame Frame
	}{
		{"zero dimensions", Frame{Pixels: make([]byte, 16)}},
		{"negative width", Frame{Pixels: make([]byte, 16), Width: -1, Height: 2, Stride: 8}},
		{
			"stride narrower than a row",
			Frame{Pixels: make([]byte, 64), Width: 4, Height: 2, Stride: 8}, // needs 16
		},
		{
			"buffer too small for the row count",
			Frame{Pixels: make([]byte, 16), Width: 4, Height: 4, Stride: 16},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.frame.Validate(); err == nil {
				t.Errorf("Validate() accepted %+v", tc.frame)
			}
		})
	}
}

// Row must skip stride padding, not width*4. Getting this wrong shears the image by the padding
// amount per row, which is the bug this test exists to catch.
func TestFrameRowSkipsPadding(t *testing.T) {
	const w, h, stride = 2, 3, 16 // 8 bytes of image, 8 bytes of padding per row
	buf := make([]byte, h*stride)
	for y := 0; y < h; y++ {
		for i := 0; i < w*4; i++ {
			buf[y*stride+i] = byte(0x10 * (y + 1))
		}
		for i := w * 4; i < stride; i++ {
			buf[y*stride+i] = 0xFF // padding: must never be returned
		}
	}
	f := Frame{Pixels: buf, Width: w, Height: h, Stride: stride}

	for y := 0; y < h; y++ {
		row, err := f.Row(y)
		if err != nil {
			t.Fatalf("Row(%d): %v", y, err)
		}
		if len(row) != w*4 {
			t.Fatalf("Row(%d) length = %d, want %d", y, len(row), w*4)
		}
		want := byte(0x10 * (y + 1))
		for i, b := range row {
			if b != want {
				t.Fatalf("Row(%d)[%d] = %#x, want %#x — stride padding leaked into the row",
					y, i, b, want)
			}
		}
	}
}

func TestFrameRowOutOfRange(t *testing.T) {
	f := Frame{Pixels: make([]byte, 64), Width: 2, Height: 2, Stride: 8}
	for _, y := range []int{-1, 2, 100} {
		if _, err := f.Row(y); err == nil {
			t.Errorf("Row(%d) should fail for a height-2 frame", y)
		}
	}
}

func TestFrameReleaseCalledOnceAndSafeOnZero(t *testing.T) {
	calls := 0
	f := NewFrame(make([]byte, 16), 2, 2, 8, time.Now(), 7, nil, func() { calls++ })

	f.Release()
	f.Release()
	f.Release()
	if calls != 1 {
		t.Errorf("release hook called %d times, want exactly 1", calls)
	}

	var zero Frame
	zero.Release() // must not panic
}

func TestNewFramePreservesFields(t *testing.T) {
	at := time.Now()
	dirty := []Rect{{X: 1, Y: 2, Width: 3, Height: 4}}
	f := NewFrame(make([]byte, 32), 4, 2, 16, at, 42, dirty, nil)

	if f.Width != 4 || f.Height != 2 || f.Stride != 16 {
		t.Errorf("geometry = %dx%d stride %d, want 4x2 stride 16", f.Width, f.Height, f.Stride)
	}
	if !f.CapturedAt.Equal(at) {
		t.Errorf("CapturedAt = %s, want %s", f.CapturedAt, at)
	}
	if f.Sequence != 42 {
		t.Errorf("Sequence = %d, want 42", f.Sequence)
	}
	if len(f.Dirty) != 1 || f.Dirty[0] != dirty[0] {
		t.Errorf("Dirty = %+v, want %+v", f.Dirty, dirty)
	}
	if err := f.Validate(); err != nil {
		t.Errorf("Validate() = %v", err)
	}
}

func TestRectEmpty(t *testing.T) {
	tests := []struct {
		rect Rect
		want bool
	}{
		{Rect{Width: 1, Height: 1}, false},
		{Rect{Width: 0, Height: 1}, true},
		{Rect{Width: 1, Height: 0}, true},
		{Rect{Width: -1, Height: 5}, true},
	}
	for _, tc := range tests {
		if got := tc.rect.Empty(); got != tc.want {
			t.Errorf("Rect%+v.Empty() = %t, want %t", tc.rect, got, tc.want)
		}
	}
}

func TestInfoString(t *testing.T) {
	i := Info{Name: "dxgi", Adapter: "Basic Render Driver", Output: `\\.\DISPLAY1`, Width: 1024, Height: 768}
	if s := i.String(); s == "" {
		t.Error("Info.String() is empty")
	}
}
