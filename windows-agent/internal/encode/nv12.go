package encode

import "fmt"

// NV12 is what the Media Foundation H.264 encoder accepts, and capture produces BGRA, so every
// frame is converted. This is pure Go and platform-independent, which makes it both testable off
// Windows and the most likely CPU cost in the pipeline — see BGRAToNV12.
//
// NV12 layout, for a width*height image:
//
//	Y plane : height rows of width bytes           (one luma sample per pixel)
//	UV plane: height/2 rows of width bytes         (one interleaved U,V pair per 2x2 block)
//
// The UV plane is byte-interleaved as U,V,U,V — not two separate planes. That is the difference
// between NV12 and I420, and getting it wrong produces a recognisable image with wildly wrong
// colours rather than an error.

// NV12Size returns the byte size of an NV12 buffer for the given dimensions.
func NV12Size(width, height int) int {
	return width*height + width*(height/2)
}

// BGRAToNV12 converts a BGRA frame to NV12.
//
// srcStride is the source's byte offset between rows, which is not necessarily width*4: a D3D11
// staging texture's row pitch is padded. dst must be at least NV12Size(width, height).
//
// Dimensions must be even. 4:2:0 chroma has one sample per 2x2 block, so an odd dimension has no
// representation and would leave a half-covered edge.
//
// Colour: BT.601 limited range ("studio swing", Y in 16..235, chroma in 16..240), using the
// standard integer approximation. BT.601 rather than BT.709 because nothing here writes VUI
// colour information into the bitstream, so a decoder falls back to its own default — which is
// BT.601 at standard-definition sizes. Matching that default is what keeps the picture from
// looking washed out; if VUI signalling is added later, this choice must be revisited alongside
// it, not independently.
func BGRAToNV12(dst, src []byte, width, height, srcStride int) error {
	if width <= 0 || height <= 0 {
		return fmt.Errorf("dimensions must be positive, got %dx%d", width, height)
	}
	if width%2 != 0 || height%2 != 0 {
		return fmt.Errorf("dimensions must be even for 4:2:0 chroma, got %dx%d", width, height)
	}
	if srcStride < width*4 {
		return fmt.Errorf("source stride %d is smaller than one row of %d BGRA pixels (%d bytes)",
			srcStride, width, width*4)
	}
	// The final row need not carry its stride padding.
	needSrc := (height-1)*srcStride + width*4
	if len(src) < needSrc {
		return fmt.Errorf("source is %d bytes, need at least %d for %dx%d at stride %d",
			len(src), needSrc, width, height, srcStride)
	}
	if need := NV12Size(width, height); len(dst) < need {
		return fmt.Errorf("destination is %d bytes, need %d for %dx%d NV12", len(dst), need, width, height)
	}

	yPlane := dst[:width*height]
	uvPlane := dst[width*height : width*height+width*(height/2)]

	// Two source rows and one UV row per iteration: chroma is subsampled vertically as well as
	// horizontally, so pairing the rows here avoids a second pass over the image.
	for y := 0; y < height; y += 2 {
		// Re-slice per row so the inner loops are indexed from zero. This is what lets the
		// compiler drop most bounds checks, and it matters: this function touches every pixel
		// of every frame.
		row0 := src[y*srcStride : y*srcStride+width*4]
		row1 := src[(y+1)*srcStride : (y+1)*srcStride+width*4]
		yRow0 := yPlane[y*width : (y+1)*width]
		yRow1 := yPlane[(y+1)*width : (y+2)*width]
		uvRow := uvPlane[(y/2)*width : (y/2+1)*width]

		for x := 0; x < width; x += 2 {
			p := x * 4

			// BGRA byte order: B, G, R, A. Alpha is ignored — the desktop is opaque, and
			// duplication frequently reports alpha 0 regardless.
			b00, g00, r00 := int32(row0[p]), int32(row0[p+1]), int32(row0[p+2])
			b01, g01, r01 := int32(row0[p+4]), int32(row0[p+5]), int32(row0[p+6])
			b10, g10, r10 := int32(row1[p]), int32(row1[p+1]), int32(row1[p+2])
			b11, g11, r11 := int32(row1[p+4]), int32(row1[p+5]), int32(row1[p+6])

			yRow0[x] = luma(r00, g00, b00)
			yRow0[x+1] = luma(r01, g01, b01)
			yRow1[x] = luma(r10, g10, b10)
			yRow1[x+1] = luma(r11, g11, b11)

			// Average the 2x2 block before converting, rather than point-sampling one corner.
			// Point sampling is cheaper but visibly aliases coloured text, which is most of what
			// a remote desktop shows.
			r := (r00 + r01 + r10 + r11) >> 2
			g := (g00 + g01 + g10 + g11) >> 2
			b := (b00 + b01 + b10 + b11) >> 2

			uvRow[x] = chromaU(r, g, b)
			uvRow[x+1] = chromaV(r, g, b)
		}
	}
	return nil
}

// BT.601 limited-range integer coefficients, scaled by 256.
//
// Y = ( 66R + 129G +  25B + 128) >> 8 +  16
// U = (-38R -  74G + 112B + 128) >> 8 + 128
// V = (112R -  94G -  18B + 128) >> 8 + 128
//
// The +128 before the shift is rounding, not an offset; the trailing constants are the range
// offsets. Conflating the two is a classic source of a slightly dark or green picture.

func luma(r, g, b int32) byte {
	return clampByte(((66*r + 129*g + 25*b + 128) >> 8) + 16)
}

func chromaU(r, g, b int32) byte {
	return clampByte(((-38*r - 74*g + 112*b + 128) >> 8) + 128)
}

func chromaV(r, g, b int32) byte {
	return clampByte(((112*r - 94*g - 18*b + 128) >> 8) + 128)
}

// clampByte saturates to 0..255.
//
// Needed despite limited-range coefficients: rounding at the extremes can push a result one past
// the range, and in Go a conversion to byte truncates silently rather than saturating, which
// wraps white to black.
func clampByte(v int32) byte {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return byte(v)
}
