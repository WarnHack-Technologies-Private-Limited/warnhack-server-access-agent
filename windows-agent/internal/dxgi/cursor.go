package dxgi

// Cursor shape handling.
//
// Desktop Duplication never draws the hardware pointer into the captured image — it reports
// the pointer separately. Earlier this agent composited a fixed arrow into every frame, which
// was wrong twice over: the arrow lagged the real pointer by a full round trip, and it was
// always an arrow even over a text field or a window edge. Now the pointer is not drawn into
// the video at all. The viewer renders the browser's own cursor (instant, at the true
// position) and the agent sends only the *shape* so that cursor looks right.
//
// This file converts the three DXGI pointer-shape formats into one straight RGBA bitmap the
// viewer can hand to CSS. It is platform-independent so the bit-twiddling is tested on the
// Linux CI runner, where no real pointer exists.

// Pointer shape types, from DXGI_OUTDUPL_POINTER_SHAPE_TYPE.
const (
	pointerShapeMonochrome  = 1
	pointerShapeColor       = 2
	pointerShapeMaskedColor = 4
)

// CursorShape is a pointer image converted to straight RGBA, plus its hotspot.
//
// Width and Height are the real cursor size in pixels. RGBA is Width*Height*4 bytes, row-major,
// no padding, non-premultiplied, R,G,B,A order — what a <canvas> and a CSS cursor data URL both
// expect. HotX and HotY are the click point, measured from the top-left.
type CursorShape struct {
	Width, Height int
	HotX, HotY    int
	RGBA          []byte
}

// decodeCursorShape converts a raw DXGI pointer-shape buffer into RGBA.
//
// shapeType is DXGI_OUTDUPL_POINTER_SHAPE_INFO.Type; width, height and pitch come from the same
// struct; raw is the shape buffer GetFramePointerShape filled. It returns nil for an empty or
// malformed shape rather than erroring: a bad cursor must never take the session down.
func decodeCursorShape(shapeType uint32, width, height, pitch int, hotX, hotY int, raw []byte) *CursorShape {
	if width <= 0 || height <= 0 || pitch <= 0 {
		return nil
	}

	switch shapeType {
	case pointerShapeColor:
		return decodeColorCursor(width, height, pitch, hotX, hotY, raw)
	case pointerShapeMaskedColor:
		return decodeMaskedColorCursor(width, height, pitch, hotX, hotY, raw)
	case pointerShapeMonochrome:
		return decodeMonochromeCursor(width, height, pitch, hotX, hotY, raw)
	default:
		return nil
	}
}

// decodeColorCursor handles the 32-bpp BGRA-with-alpha format — the common case for modern
// cursors. The bytes are already what we want bar the B/R swap.
func decodeColorCursor(width, height, pitch, hotX, hotY int, raw []byte) *CursorShape {
	if len(raw) < (height-1)*pitch+width*4 {
		return nil
	}
	out := make([]byte, width*height*4)
	for y := 0; y < height; y++ {
		srcRow := y * pitch
		dstRow := y * width * 4
		for x := 0; x < width; x++ {
			s := srcRow + x*4
			d := dstRow + x*4
			out[d+0] = raw[s+2] // R ← B
			out[d+1] = raw[s+1] // G
			out[d+2] = raw[s+0] // B ← R
			out[d+3] = raw[s+3] // A
		}
	}
	return &CursorShape{Width: width, Height: height, HotX: hotX, HotY: hotY, RGBA: out}
}

// decodeMaskedColorCursor handles the 32-bpp masked format. Each pixel's alpha byte is a mask,
// not an opacity: 0 means "draw this colour opaque", 0xFF means "XOR the colour with the screen
// underneath". The browser has no screen pixels to XOR against, so an inverting pixel is drawn
// transparent — the same choice RDP clients make for this uncommon case. Opaque pixels keep
// their colour.
func decodeMaskedColorCursor(width, height, pitch, hotX, hotY int, raw []byte) *CursorShape {
	if len(raw) < (height-1)*pitch+width*4 {
		return nil
	}
	out := make([]byte, width*height*4)
	for y := 0; y < height; y++ {
		srcRow := y * pitch
		dstRow := y * width * 4
		for x := 0; x < width; x++ {
			s := srcRow + x*4
			d := dstRow + x*4
			if raw[s+3] == 0 {
				out[d+0] = raw[s+2]
				out[d+1] = raw[s+1]
				out[d+2] = raw[s+0]
				out[d+3] = 0xFF
			}
			// mask byte 0xFF (invert) → left fully transparent (zeroed).
		}
	}
	return &CursorShape{Width: width, Height: height, HotX: hotX, HotY: hotY, RGBA: out}
}

// decodeMonochromeCursor handles the 1-bpp format used by classic I-beam and arrow cursors.
//
// The buffer is 2*height rows tall: the top half is the AND mask, the bottom half the XOR mask,
// each row `pitch` bytes, most-significant-bit first. The real cursor height is half the
// reported height. The four (AND, XOR) combinations:
//
//	AND=1 XOR=0 → transparent
//	AND=0 XOR=0 → opaque black
//	AND=0 XOR=1 → opaque white
//	AND=1 XOR=1 → invert screen; drawn as opaque black, the legible choice without screen pixels.
func decodeMonochromeCursor(width, reportedHeight, pitch, hotX, hotY int, raw []byte) *CursorShape {
	height := reportedHeight / 2
	if height <= 0 {
		return nil
	}
	if len(raw) < (2*height-1)*pitch+(width+7)/8 {
		return nil
	}
	out := make([]byte, width*height*4)
	for y := 0; y < height; y++ {
		andRow := y * pitch
		xorRow := (y + height) * pitch
		for x := 0; x < width; x++ {
			byteOff := x / 8
			bit := byte(0x80 >> uint(x%8))
			and := raw[andRow+byteOff]&bit != 0
			xor := raw[xorRow+byteOff]&bit != 0
			d := (y*width + x) * 4

			switch {
			case and && !xor:
				// transparent: leave zeroed
			case !and && !xor:
				out[d+0], out[d+1], out[d+2], out[d+3] = 0, 0, 0, 0xFF // black
			case !and && xor:
				out[d+0], out[d+1], out[d+2], out[d+3] = 0xFF, 0xFF, 0xFF, 0xFF // white
			default: // and && xor → invert; approximate as black
				out[d+0], out[d+1], out[d+2], out[d+3] = 0, 0, 0, 0xFF
			}
		}
	}
	return &CursorShape{Width: width, Height: height, HotX: hotX, HotY: hotY, RGBA: out}
}
