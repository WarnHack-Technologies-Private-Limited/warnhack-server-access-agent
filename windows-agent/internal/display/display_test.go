package display

import (
	"testing"
)

func TestModeUsableFor420(t *testing.T) {
	tests := []struct {
		mode Mode
		want bool
	}{
		{Mode{Width: 1920, Height: 1080}, true},
		{Mode{Width: 1024, Height: 768}, true},
		{Mode{Width: 1919, Height: 1080}, false},
		{Mode{Width: 1920, Height: 1079}, false},
		{Mode{Width: 0, Height: 1080}, false},
	}
	for _, tc := range tests {
		if got := tc.mode.UsableFor4x2x0(); got != tc.want {
			t.Errorf("%s.UsableFor4x2x0() = %t, want %t", tc.mode, got, tc.want)
		}
	}
}

func TestBestModePrefersLargestEncodable(t *testing.T) {
	modes := []Mode{
		{Width: 800, Height: 600, Frequency: 60},
		{Width: 1920, Height: 1080, Frequency: 60},
		{Width: 1024, Height: 768, Frequency: 75},
		{Width: 2560, Height: 1440, Frequency: 60},
	}
	got, ok := BestMode(modes, 0, 0)
	if !ok {
		t.Fatal("BestMode found nothing")
	}
	if got.Width != 2560 || got.Height != 1440 {
		t.Errorf("BestMode = %s, want 2560x1440", got)
	}
}

func TestBestModeRespectsBounds(t *testing.T) {
	modes := []Mode{
		{Width: 800, Height: 600},
		{Width: 1920, Height: 1080},
		{Width: 2560, Height: 1440},
	}
	got, ok := BestMode(modes, 1920, 1080)
	if !ok {
		t.Fatal("BestMode found nothing within bounds")
	}
	if got.Width != 1920 || got.Height != 1080 {
		t.Errorf("BestMode(max 1920x1080) = %s, want 1920x1080", got)
	}
}

// An odd mode must never be chosen: the encoder rejects it, so selecting it would turn an
// available-modes problem into an encoder error further down the pipeline.
func TestBestModeSkipsOddDimensions(t *testing.T) {
	modes := []Mode{
		{Width: 1365, Height: 1023}, // largest, but unencodable
		{Width: 1024, Height: 768},
	}
	got, ok := BestMode(modes, 0, 0)
	if !ok {
		t.Fatal("BestMode found nothing")
	}
	if got.Width != 1024 || got.Height != 768 {
		t.Errorf("BestMode = %s, want 1024x768; an odd mode was selected", got)
	}
}

func TestBestModeEmpty(t *testing.T) {
	if _, ok := BestMode(nil, 0, 0); ok {
		t.Error("BestMode reported success on an empty list")
	}
	if _, ok := BestMode([]Mode{{Width: 1921, Height: 1081}}, 0, 0); ok {
		t.Error("BestMode reported success when only an odd mode was available")
	}
}

func TestBestModePrefersHigherRefreshAtSameSize(t *testing.T) {
	modes := []Mode{
		{Width: 1920, Height: 1080, Frequency: 30},
		{Width: 1920, Height: 1080, Frequency: 60},
	}
	got, _ := BestMode(modes, 0, 0)
	if got.Frequency != 60 {
		t.Errorf("BestMode frequency = %d, want 60", got.Frequency)
	}
}

func TestHasMode(t *testing.T) {
	modes := []Mode{{Width: 1024, Height: 768}, {Width: 1920, Height: 1080}}
	if !HasMode(modes, 1920, 1080) {
		t.Error("HasMode missed 1920x1080")
	}
	if HasMode(modes, 3840, 2160) {
		t.Error("HasMode found a mode that is not present")
	}
}

func TestDedupeModesKeepsHighestRefresh(t *testing.T) {
	modes := []Mode{
		{Width: 1024, Height: 768, BitsPerPixel: 32, Frequency: 60},
		{Width: 1024, Height: 768, BitsPerPixel: 32, Frequency: 75},
		{Width: 1024, Height: 768, BitsPerPixel: 16, Frequency: 60},
		{Width: 1920, Height: 1080, BitsPerPixel: 32, Frequency: 60},
	}
	got := DedupeModes(modes)
	if len(got) != 3 {
		t.Fatalf("DedupeModes returned %d modes, want 3: %v", len(got), got)
	}
	// Largest first.
	if got[0].Width != 1920 {
		t.Errorf("first mode = %s, want 1920x1080 first", got[0])
	}
	for _, m := range got {
		if m.Width == 1024 && m.BitsPerPixel == 32 && m.Frequency != 75 {
			t.Errorf("1024x768x32 kept frequency %d, want the highest, 75", m.Frequency)
		}
	}
}

func TestSortModesLargestFirst(t *testing.T) {
	modes := []Mode{
		{Width: 800, Height: 600},
		{Width: 2560, Height: 1440},
		{Width: 1024, Height: 768},
	}
	SortModes(modes)
	for i := 1; i < len(modes); i++ {
		if modes[i-1].Pixels() < modes[i].Pixels() {
			t.Errorf("not sorted largest first: %s before %s", modes[i-1], modes[i])
		}
	}
}
