package encode

import (
	"testing"
)

// bgraFrame builds a BGRA buffer with the given stride, filled by fn(x, y) -> (b, g, r).
func bgraFrame(w, h, stride int, fn func(x, y int) (byte, byte, byte)) []byte {
	buf := make([]byte, (h-1)*stride+w*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			b, g, r := fn(x, y)
			p := y*stride + x*4
			buf[p], buf[p+1], buf[p+2] = b, g, r
			if p+3 < len(buf) {
				buf[p+3] = 0 // alpha 0, as duplication commonly reports
			}
		}
	}
	return buf
}

func TestNV12Size(t *testing.T) {
	tests := []struct {
		w, h, want int
	}{
		{2, 2, 2*2 + 2*1},
		{1024, 768, 1024*768 + 1024*384},
		{1920, 1080, 1920*1080 + 1920*540},
	}
	for _, tc := range tests {
		if got := NV12Size(tc.w, tc.h); got != tc.want {
			t.Errorf("NV12Size(%d,%d) = %d, want %d", tc.w, tc.h, got, tc.want)
		}
	}
}

// Black and white are the two values most likely to expose a range or rounding error, and
// limited-range BT.601 puts them at 16 and 235 rather than 0 and 255.
func TestBGRAToNV12BlackAndWhite(t *testing.T) {
	const w, h = 4, 4
	tests := []struct {
		name      string
		b, g, r   byte
		wantY     byte
		wantU     byte
		wantV     byte
		tolerance int
		neutralUV bool
	}{
		{name: "black", b: 0, g: 0, r: 0, wantY: 16, wantU: 128, wantV: 128, neutralUV: true},
		{name: "white", b: 255, g: 255, r: 255, wantY: 235, wantU: 128, wantV: 128, tolerance: 1, neutralUV: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := bgraFrame(w, h, w*4, func(x, y int) (byte, byte, byte) { return tc.b, tc.g, tc.r })
			dst := make([]byte, NV12Size(w, h))
			if err := BGRAToNV12(dst, src, w, h, w*4); err != nil {
				t.Fatalf("BGRAToNV12: %v", err)
			}

			for i := 0; i < w*h; i++ {
				if diff(dst[i], tc.wantY) > tc.tolerance {
					t.Fatalf("Y[%d] = %d, want %d (+/-%d)", i, dst[i], tc.wantY, tc.tolerance)
				}
			}
			if tc.neutralUV {
				uv := dst[w*h:]
				for i := 0; i < len(uv); i += 2 {
					if diff(uv[i], 128) > 1 || diff(uv[i+1], 128) > 1 {
						t.Fatalf("grey should have neutral chroma; uv[%d:%d] = %d,%d",
							i, i+2, uv[i], uv[i+1])
					}
				}
			}
		})
	}
}

// Primary colours pin the chroma signs. A U/V swap still yields a plausible-looking image, so
// checking the direction of each is what catches it.
func TestBGRAToNV12PrimaryColourChromaDirection(t *testing.T) {
	const w, h = 2, 2
	tests := []struct {
		name    string
		b, g, r byte
		// U is blue-difference, V is red-difference, so blue raises U and red raises V.
		wantUAbove128 bool
		wantVAbove128 bool
	}{
		{name: "red", r: 255, wantUAbove128: false, wantVAbove128: true},
		{name: "blue", b: 255, wantUAbove128: true, wantVAbove128: false},
		{name: "green", g: 255, wantUAbove128: false, wantVAbove128: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := bgraFrame(w, h, w*4, func(x, y int) (byte, byte, byte) { return tc.b, tc.g, tc.r })
			dst := make([]byte, NV12Size(w, h))
			if err := BGRAToNV12(dst, src, w, h, w*4); err != nil {
				t.Fatalf("BGRAToNV12: %v", err)
			}
			u, v := dst[w*h], dst[w*h+1]

			if (u > 128) != tc.wantUAbove128 {
				t.Errorf("%s: U = %d, expected %s 128 — U and V may be swapped",
					tc.name, u, aboveBelow(tc.wantUAbove128))
			}
			if (v > 128) != tc.wantVAbove128 {
				t.Errorf("%s: V = %d, expected %s 128 — U and V may be swapped",
					tc.name, v, aboveBelow(tc.wantVAbove128))
			}
		})
	}
}

// A padded source stride is the case a naive implementation gets wrong, and the symptom is a
// progressively sheared image rather than an error.
func TestBGRAToNV12PaddedStride(t *testing.T) {
	const w, h = 4, 4
	const stride = 32 // 16 bytes of image, 16 of padding

	// Distinct luma per row so a stride mistake shows up as rows reading the wrong data.
	src := make([]byte, (h-1)*stride+w*4)
	for y := 0; y < h; y++ {
		level := byte(40 * (y + 1))
		for x := 0; x < w; x++ {
			p := y*stride + x*4
			src[p], src[p+1], src[p+2] = level, level, level
		}
		for i := w * 4; i < stride && y*stride+i < len(src); i++ {
			src[y*stride+i] = 0xFF // padding must never be read
		}
	}

	dst := make([]byte, NV12Size(w, h))
	if err := BGRAToNV12(dst, src, w, h, stride); err != nil {
		t.Fatalf("BGRAToNV12: %v", err)
	}

	// Each Y row must be uniform and increase with y. Reading padding would produce 235-ish
	// values in the right-hand columns.
	var prev int
	for y := 0; y < h; y++ {
		row := dst[y*w : (y+1)*w]
		for x := 1; x < w; x++ {
			if row[x] != row[0] {
				t.Fatalf("row %d is not uniform: %v — stride padding leaked in", y, row)
			}
		}
		if y > 0 && int(row[0]) <= prev {
			t.Fatalf("row %d luma %d did not increase over %d", y, row[0], prev)
		}
		prev = int(row[0])
	}
}

// Chroma must average the 2x2 block rather than point-sampling a corner, otherwise coloured text
// aliases badly — and text is most of what a remote desktop shows.
func TestBGRAToNV12ChromaAveragesBlock(t *testing.T) {
	const w, h = 2, 2
	// Three black pixels and one pure red pixel. Point sampling the top-left corner would give
	// neutral chroma; averaging gives a quarter-strength red.
	src := bgraFrame(w, h, w*4, func(x, y int) (byte, byte, byte) {
		if x == 1 && y == 1 {
			return 0, 0, 255
		}
		return 0, 0, 0
	})
	dst := make([]byte, NV12Size(w, h))
	if err := BGRAToNV12(dst, src, w, h, w*4); err != nil {
		t.Fatalf("BGRAToNV12: %v", err)
	}
	v := dst[w*h+1]
	if v <= 129 {
		t.Errorf("V = %d, expected clearly above neutral; chroma looks point-sampled rather than averaged", v)
	}
	// A single red pixel of four must not reach the full-red value, which is about 240.
	if v > 200 {
		t.Errorf("V = %d, too high for one red pixel in four; the block is not being averaged", v)
	}
}

func TestBGRAToNV12Rejects(t *testing.T) {
	const w, h = 4, 4
	good := bgraFrame(w, h, w*4, func(x, y int) (byte, byte, byte) { return 1, 2, 3 })
	goodDst := make([]byte, NV12Size(w, h))

	tests := []struct {
		name         string
		dst, src     []byte
		w, h, stride int
	}{
		{"odd width", goodDst, good, 3, 4, 12},
		{"odd height", goodDst, good, 4, 3, 16},
		{"zero width", goodDst, good, 0, 4, 16},
		{"negative height", goodDst, good, 4, -2, 16},
		{"stride narrower than a row", goodDst, good, w, h, w*4 - 1},
		{"source too small", goodDst, make([]byte, 8), w, h, w * 4},
		{"destination too small", make([]byte, 4), good, w, h, w * 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := BGRAToNV12(tc.dst, tc.src, tc.w, tc.h, tc.stride); err == nil {
				t.Error("BGRAToNV12 accepted an invalid conversion")
			}
		})
	}
}

// The conversion must not read or write outside its buffers for any even size, including sizes
// whose rows are not naturally aligned.
func TestBGRAToNV12ExactBufferSizes(t *testing.T) {
	for _, dim := range [][2]int{{2, 2}, {4, 2}, {2, 4}, {6, 6}, {1024, 8}, {1366, 8}, {1920, 4}} {
		w, h := dim[0], dim[1]
		if w%2 != 0 || h%2 != 0 {
			continue
		}
		stride := w * 4
		src := bgraFrame(w, h, stride, func(x, y int) (byte, byte, byte) { return byte(x), byte(y), 100 })
		dst := make([]byte, NV12Size(w, h)) // exactly enough, no slack
		if err := BGRAToNV12(dst, src, w, h, stride); err != nil {
			t.Errorf("%dx%d: %v", w, h, err)
		}
	}
}

func diff(a, b byte) int {
	d := int(a) - int(b)
	if d < 0 {
		return -d
	}
	return d
}

func aboveBelow(above bool) string {
	if above {
		return "above"
	}
	return "below"
}

func BenchmarkBGRAToNV12_1024x768(b *testing.B) {
	const w, h = 1024, 768
	src := bgraFrame(w, h, w*4, func(x, y int) (byte, byte, byte) { return byte(x), byte(y), byte(x + y) })
	dst := make([]byte, NV12Size(w, h))
	b.SetBytes(int64(w * h * 4))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := BGRAToNV12(dst, src, w, h, w*4); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBGRAToNV12_1920x1080(b *testing.B) {
	const w, h = 1920, 1080
	src := bgraFrame(w, h, w*4, func(x, y int) (byte, byte, byte) { return byte(x), byte(y), byte(x + y) })
	dst := make([]byte, NV12Size(w, h))
	b.SetBytes(int64(w * h * 4))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := BGRAToNV12(dst, src, w, h, w*4); err != nil {
			b.Fatal(err)
		}
	}
}
