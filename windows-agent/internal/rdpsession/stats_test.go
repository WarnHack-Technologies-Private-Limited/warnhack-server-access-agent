package rdpsession

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestPipelineStatsSkipsAnIdleWindow(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	start := time.Now()
	p := newPipelineStats(start)
	var in inputStats

	p.flush(log, "s", &in, start.Add(statsInterval))
	if buf.Len() != 0 {
		t.Fatalf("idle window logged: %s", buf.String())
	}
}

func TestPipelineStatsReportsRatesAndTimings(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	start := time.Now()
	p := newPipelineStats(start)
	var in inputStats

	for i := 0; i < 50; i++ {
		p.frames++
		p.bytes += 10_000
		p.encode.add(8 * time.Millisecond)
	}
	p.encode.add(0) // n=51: avg slightly under 8
	in.add(2 * time.Millisecond)

	p.flush(log, "s", &in, start.Add(10*time.Second))
	out := buf.String()
	for _, want := range []string{`"fps":5`, `"kbps":400`, `"encodeMsMax":8`, `"inputEvents":1`} {
		if !strings.Contains(out, want) {
			t.Errorf("log %s missing %s", out, want)
		}
	}
	// The window resets after a flush.
	if p.frames != 0 || p.encode.n != 0 {
		t.Fatalf("window not reset: %+v", p)
	}
}

func TestPipelineStatsDue(t *testing.T) {
	start := time.Now()
	p := newPipelineStats(start)
	if p.due(start.Add(statsInterval - time.Millisecond)) {
		t.Fatal("due too early")
	}
	if !p.due(start.Add(statsInterval)) {
		t.Fatal("not due at the interval")
	}
}
