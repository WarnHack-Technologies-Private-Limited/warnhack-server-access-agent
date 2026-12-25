package dxgi

import "testing"

func TestDecodeColorCursorSwapsBandR(t *testing.T) {
	// 1x1 BGRA pixel: B=10 G=20 R=30 A=40, pitch = 4.
	raw := []byte{10, 20, 30, 40}
	cs := decodeCursorShape(pointerShapeColor, 1, 1, 4, 2, 3, raw)
	if cs == nil {
		t.Fatal("nil shape")
	}
	if cs.Width != 1 || cs.Height != 1 || cs.HotX != 2 || cs.HotY != 3 {
		t.Fatalf("unexpected geometry %+v", cs)
	}
	want := []byte{30, 20, 10, 40} // R,G,B,A
	for i := range want {
		if cs.RGBA[i] != want[i] {
			t.Fatalf("RGBA=%v want %v", cs.RGBA, want)
		}
	}
}

func TestDecodeColorCursorRejectsShortBuffer(t *testing.T) {
	if cs := decodeCursorShape(pointerShapeColor, 2, 2, 8, 0, 0, []byte{1, 2, 3}); cs != nil {
		t.Fatalf("expected nil for a short buffer, got %+v", cs)
	}
}

func TestDecodeMaskedColorTransparentWhereInverted(t *testing.T) {
	// Two pixels: first mask=0 (opaque), second mask=0xFF (invert → transparent).
	raw := []byte{
		10, 20, 30, 0x00,
		10, 20, 30, 0xFF,
	}
	cs := decodeCursorShape(pointerShapeMaskedColor, 2, 1, 8, 0, 0, raw)
	if cs == nil {
		t.Fatal("nil shape")
	}
	if cs.RGBA[3] != 0xFF {
		t.Fatalf("opaque pixel alpha = %d, want 255", cs.RGBA[3])
	}
	if cs.RGBA[7] != 0x00 {
		t.Fatalf("inverted pixel alpha = %d, want 0 (transparent)", cs.RGBA[7])
	}
}

func TestDecodeMonochromeCursor(t *testing.T) {
	// 8x1 cursor stored as 8x2 (AND over XOR), pitch = 1 byte/row.
	// AND row: 0b1000_0000 → pixel0 AND=1, rest AND=0.
	// XOR row: 0b0100_0000 → pixel1 XOR=1, rest XOR=0.
	// Expect: pixel0 transparent (AND=1,XOR=0); pixel1 white (AND=0,XOR=1); others black.
	raw := []byte{0b1000_0000, 0b0100_0000}
	cs := decodeCursorShape(pointerShapeMonochrome, 8, 2, 1, 0, 0, raw)
	if cs == nil {
		t.Fatal("nil shape")
	}
	if cs.Height != 1 {
		t.Fatalf("height = %d, want 1 (reported height halved)", cs.Height)
	}
	if cs.RGBA[3] != 0 {
		t.Fatalf("pixel0 alpha = %d, want 0 (transparent)", cs.RGBA[3])
	}
	// pixel1 white, opaque
	if cs.RGBA[4] != 255 || cs.RGBA[5] != 255 || cs.RGBA[6] != 255 || cs.RGBA[7] != 255 {
		t.Fatalf("pixel1 = %v, want white opaque", cs.RGBA[4:8])
	}
	// pixel2 black, opaque
	if cs.RGBA[8] != 0 || cs.RGBA[11] != 255 {
		t.Fatalf("pixel2 = %v, want black opaque", cs.RGBA[8:12])
	}
}

func TestDecodeCursorShapeRejectsGarbageType(t *testing.T) {
	if cs := decodeCursorShape(99, 1, 1, 4, 0, 0, []byte{0, 0, 0, 0}); cs != nil {
		t.Fatalf("expected nil for unknown type, got %+v", cs)
	}
}
