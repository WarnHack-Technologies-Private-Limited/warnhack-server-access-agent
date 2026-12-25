//go:build windows

package stack

func init() {
	register(Candidate{
		Name:        NameDXGI,
		Description: "DXGI Desktop Duplication: GPU compositor frames, dirty rectangles, changes only",
		New:         NewDXGI,
	})
	register(Candidate{
		Name:        NameGDI,
		Description: "GDI BitBlt: full-frame CPU blit, always produces a frame, no exclusive access",
		New:         NewGDI,
	})
}
