//go:build windows

package stack

import (
	"errors"
	"fmt"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/dxgi"
)

// NameDXGI identifies the Desktop Duplication candidate.
const NameDXGI = "dxgi"

// NewDXGI builds the Desktop Duplication capture stack.
//
// This is candidate A/C on the capture side: frames come from the GPU
// compositor, so the CPU only pays for the staging copy. It reports dirty rectangles, which a
// bandwidth-conscious encoder can use, and it can tell a pointer-only update from a real repaint.
//
// Its constraint is that it produces a frame only when the desktop changes, so an idle screen
// yields timeouts rather than frames. That is correct behaviour, not a stall.
func NewDXGI() capture.Stack {
	return &runner{
		name: NameDXGI,
		open: func(cfg capture.Config) (source, error) {
			d, err := dxgi.Open(cfg.Output)
			if err != nil {
				return nil, mapDXGIError(err)
			}
			return &dxgiSource{d: d, wantDirty: cfg.WantDirtyRects}, nil
		},
	}
}

type dxgiSource struct {
	d         *dxgi.Duplicator
	wantDirty bool
}

func (s *dxgiSource) Next(dst []byte, timeout time.Duration) (sourceFrame, error) {
	f, err := s.d.Next(dst, timeout)
	if err != nil {
		return sourceFrame{}, mapDXGIError(err)
	}
	sf := sourceFrame{
		Stride:     f.Stride,
		CapturedAt: f.CapturedAt,
		MouseOnly:  f.MouseOnly,
	}
	// Forward a pointer update only when there is one: a visibility change, a new shape, or
	// both. The viewer renders its own cursor, so the agent sends what it looks like and
	// whether it shows, never a position.
	if f.CursorVisibleChanged || f.CursorShape != nil {
		cu := &capture.CursorUpdate{
			VisibleValid: f.CursorVisibleChanged,
			Visible:      f.CursorVisible,
		}
		if f.CursorShape != nil {
			cu.Shape = &capture.CursorShape{
				Width:  f.CursorShape.Width,
				Height: f.CursorShape.Height,
				HotX:   f.CursorShape.HotX,
				HotY:   f.CursorShape.HotY,
				RGBA:   f.CursorShape.RGBA,
			}
		}
		sf.Cursor = cu
	}
	if s.wantDirty && len(f.Dirty) > 0 {
		sf.Dirty = make([]capture.Rect, 0, len(f.Dirty))
		for _, r := range f.Dirty {
			sf.Dirty = append(sf.Dirty, capture.Rect{X: r.X, Y: r.Y, Width: r.Width, Height: r.Height})
		}
	}
	return sf, nil
}

func (s *dxgiSource) BufferSize() int { return s.d.BufferSize() }

func (s *dxgiSource) Info() capture.Info {
	w, h := s.d.Size()
	left, top := s.d.Origin()
	return capture.Info{
		Name:               NameDXGI,
		Adapter:            s.d.Adapter(),
		Output:             s.d.Output(),
		Width:              w,
		Height:             h,
		DesktopX:           left,
		DesktopY:           top,
		DisplayCount:       dxgi.AttachedOutputCount(),
		DirtyRects:         true,
		AcceleratedCapture: true,
	}
}

func (s *dxgiSource) Close() error { return s.d.Close() }

// mapDXGIError translates the dxgi package's errors onto the capture package's vocabulary.
//
// The mapping exists because the agent's response differs for each, and neither the raw HRESULT
// nor a generic error makes the difference visible: one means run `tscon`, one means relaunch the
// helper on another desktop, one means retry later, and one is not an error at all.
func mapDXGIError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, dxgi.ErrTimeout):
		return errSourceTimeout
	case errors.Is(err, dxgi.ErrNoOutputs):
		return fmt.Errorf("%w: %v", capture.ErrNoDisplaySurface, err)
	case errors.Is(err, dxgi.ErrAccessDenied):
		return fmt.Errorf("%w: %v", capture.ErrWrongDesktop, err)
	case errors.Is(err, dxgi.ErrDuplicationBusy):
		return fmt.Errorf("%w: %v", capture.ErrDuplicationBusy, err)
	case errors.Is(err, dxgi.ErrAccessLost):
		// DXGI_ERROR_ACCESS_LOST covers a desktop switch, a display mode change and a session
		// disconnect. All three need the same response — rebuild on the current desktop — so
		// they collapse onto one error rather than being guessed apart.
		return fmt.Errorf("%w: %v", capture.ErrDesktopSwitched, err)
	default:
		return err
	}
}
