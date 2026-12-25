// Package display enumerates and changes the desktop display mode.
//
// Two reasons this exists. A cloud host without a screen starts at
// 1024x768, which is too small to work with. And the RESOLUTION_REQUEST frame (0x2B) lets a
// viewer ask for a resolution, and something has to carry that out.
//
// A previous attempt at this from PowerShell returned DISP_CHANGE_BADPARAM and enumerated zero
// modes, which said nothing about what Windows permits — the DEVMODE struct was simply the wrong
// shape. That is the failure this package is built to avoid, which is why the struct layout is
// size-asserted in a test rather than assumed.
//
// This file holds the platform-independent types so they are testable anywhere; the syscalls live
// in display_windows.go.
package display

import (
	"errors"
	"fmt"
	"sort"
)

// Mode is one display mode.
type Mode struct {
	Width, Height int
	BitsPerPixel  int
	Frequency     int
}

func (m Mode) String() string {
	s := fmt.Sprintf("%dx%d", m.Width, m.Height)
	if m.BitsPerPixel > 0 {
		s += fmt.Sprintf(" %dbpp", m.BitsPerPixel)
	}
	if m.Frequency > 0 {
		s += fmt.Sprintf(" @%dHz", m.Frequency)
	}
	return s
}

// Pixels is the mode's area, used to order modes by size.
func (m Mode) Pixels() int { return m.Width * m.Height }

// UsableFor4x2x0 reports whether the mode can be encoded as H.264 4:2:0 without losing a row or
// column. Odd dimensions have no chroma representation.
func (m Mode) UsableFor4x2x0() bool {
	return m.Width > 0 && m.Height > 0 && m.Width%2 == 0 && m.Height%2 == 0
}

// Errors from this package.
var (
	// ErrModeUnsupported means the display driver rejected the mode. On a host with no physical
	// monitor this is the expected answer for anything the basic display adapter does not offer,
	// and it is not a failure of the agent.
	ErrModeUnsupported = errors.New("the display driver does not support that mode")

	// ErrRestartRequired means the change was accepted but needs a reboot, which makes it
	// useless for changing resolution during a live session.
	ErrRestartRequired = errors.New("the mode change requires a restart")

	// ErrNoDisplay means there is no display device to query, which is the same underlying
	// condition capture.ErrNoDisplaySurface describes.
	ErrNoDisplay = errors.New("no display device available")
)

// SortModes orders modes largest first, then by refresh rate, so the best candidate is first.
func SortModes(modes []Mode) {
	sort.Slice(modes, func(i, j int) bool {
		if modes[i].Pixels() != modes[j].Pixels() {
			return modes[i].Pixels() > modes[j].Pixels()
		}
		if modes[i].Width != modes[j].Width {
			return modes[i].Width > modes[j].Width
		}
		return modes[i].Frequency > modes[j].Frequency
	})
}

// BestMode picks the largest mode not exceeding maxWidth x maxHeight that is encodable as 4:2:0.
//
// Zero for either bound means unbounded. Returns false when nothing qualifies, which a caller
// must handle rather than falling back to a guess: encoding at a resolution the display is not
// actually in produces a stream whose geometry disagrees with the desktop.
func BestMode(modes []Mode, maxWidth, maxHeight int) (Mode, bool) {
	var best Mode
	found := false
	for _, m := range modes {
		if !m.UsableFor4x2x0() {
			continue
		}
		if maxWidth > 0 && m.Width > maxWidth {
			continue
		}
		if maxHeight > 0 && m.Height > maxHeight {
			continue
		}
		if !found || m.Pixels() > best.Pixels() ||
			(m.Pixels() == best.Pixels() && m.Frequency > best.Frequency) {
			best = m
			found = true
		}
	}
	return best, found
}

// HasMode reports whether an exact width and height is offered, at any refresh rate or depth.
func HasMode(modes []Mode, width, height int) bool {
	for _, m := range modes {
		if m.Width == width && m.Height == height {
			return true
		}
	}
	return false
}

// DedupeModes collapses modes that differ only in fields the agent does not care about, keeping
// the highest refresh rate for each distinct size and depth.
//
// A driver typically enumerates hundreds of modes — every size crossed with every depth and
// refresh rate — and reporting all of them buries the one fact anyone wants, which is the set of
// available sizes.
func DedupeModes(modes []Mode) []Mode {
	type key struct{ w, h, bpp int }
	best := map[key]Mode{}
	for _, m := range modes {
		k := key{m.Width, m.Height, m.BitsPerPixel}
		if cur, ok := best[k]; !ok || m.Frequency > cur.Frequency {
			best[k] = m
		}
	}
	out := make([]Mode, 0, len(best))
	for _, m := range best {
		out = append(out, m)
	}
	SortModes(out)
	return out
}
