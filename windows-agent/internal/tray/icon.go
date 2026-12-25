package tray

// The tray icon is drawn in code rather than shipped as a resource: a white monitor glyph on a
// circle whose colour is the state. Drawing it means no build-time resource tooling and a crisp
// icon at whatever size the display's DPI asks for.

// stateColor is the circle colour for each state, as 0xRRGGBB.
var stateColor = map[IconState]uint32{
	IconOffline:   0x757575, // grey
	IconConnected: 0x2E7D32, // green
	IconAttention: 0xF9A825, // amber
	IconViewing:   0xD32F2F, // red
}

// supersample is the anti-aliasing grid per pixel side.
const supersample = 4

// IconPixels draws a size×size icon as top-down BGRA rows with straight (not premultiplied)
// alpha, the layout CreateIconIndirect expects from a 32-bit DIB.
func IconPixels(state IconState, size int) []byte {
	rgb := stateColor[state]
	r, g, b := byte(rgb>>16), byte(rgb>>8), byte(rgb)
	out := make([]byte, size*size*4)

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var bg, fg int
			for sy := 0; sy < supersample; sy++ {
				for sx := 0; sx < supersample; sx++ {
					// Sample position in the unit square.
					x := (float64(px) + (float64(sx)+0.5)/supersample) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/supersample) / float64(size)
					if inCircle(x, y) {
						bg++
						if inGlyph(x, y) {
							fg++
						}
					}
				}
			}
			total := supersample * supersample
			if bg == 0 {
				continue // transparent
			}
			// Blend white glyph over the state colour by glyph coverage within the circle.
			mix := func(c byte) byte { return byte((int(c)*(bg-fg) + 255*fg) / bg) }
			i := (py*size + px) * 4
			out[i+0] = mix(b)
			out[i+1] = mix(g)
			out[i+2] = mix(r)
			out[i+3] = byte(255 * bg / total)
		}
	}
	return out
}

func inCircle(x, y float64) bool {
	dx, dy := x-0.5, y-0.5
	return dx*dx+dy*dy <= 0.5*0.5
}

// inGlyph is a monitor: a screen outline, a neck and a base.
func inGlyph(x, y float64) bool {
	const (
		left, right  = 0.24, 0.76
		top, bottom  = 0.27, 0.62
		stroke       = 0.075
		neckL, neckR = 0.45, 0.55
		baseL, baseR = 0.34, 0.66
	)
	inOuter := x >= left && x <= right && y >= top && y <= bottom
	inInner := x > left+stroke && x < right-stroke && y > top+stroke && y < bottom-stroke
	if inOuter && !inInner {
		return true
	}
	if x >= neckL && x <= neckR && y > bottom && y <= 0.71 {
		return true
	}
	return x >= baseL && x <= baseR && y > 0.71 && y <= 0.77
}
