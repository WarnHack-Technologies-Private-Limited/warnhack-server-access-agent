package rdpsession

import (
	"log/slog"
	"sync"
	"time"
)

// statsInterval is how often a session logs its pipeline numbers. Ten seconds is short enough to
// line up with what a user describes ("it stuttered when I dragged the window") and long enough
// that the log stays readable.
const statsInterval = 10 * time.Second

// pipelineStats accumulates per-stage timings for one logging window.
//
// It exists because "the desktop feels slow" has at least five different causes — capture not
// producing frames, BGRA→NV12 conversion, the encoder, the relay write, or the network beyond it
// — and the session previously logged only a frame count at the very end, which cannot tell them
// apart. Each stage is timed where it happens so the slow one is named, not inferred.
//
// Owned by the encode pump; not safe for concurrent use. Input timings come from the read pump
// and are kept separately in inputStats.
type pipelineStats struct {
	windowStart time.Time

	frames      int // video frames encoded and sent
	cursorOnly  int // pointer-only updates (no encode)
	keyframes   int
	packets     int
	bytes       int64
	convert     stageTiming // BGRA → NV12
	encode      stageTiming // Media Foundation H.264
	send        stageTiming // writing VIDEO to the relay socket
	captureToTx stageTiming // compositor timestamp → last byte handed to the socket
}

type stageTiming struct {
	total time.Duration
	max   time.Duration
	n     int
}

func (t *stageTiming) add(d time.Duration) {
	t.total += d
	t.n++
	if d > t.max {
		t.max = d
	}
}

func (t stageTiming) avgMs() float64 {
	if t.n == 0 {
		return 0
	}
	return float64(t.total.Microseconds()) / float64(t.n) / 1000
}

func (t stageTiming) maxMs() float64 { return float64(t.max.Microseconds()) / 1000 }

func newPipelineStats(now time.Time) *pipelineStats { return &pipelineStats{windowStart: now} }

// due reports whether the window has run long enough to log.
func (p *pipelineStats) due(now time.Time) bool { return now.Sub(p.windowStart) >= statsInterval }

// flush logs the window and starts a new one. A window with no activity at all is skipped: an
// idle desktop produces no frames by design, and a log line saying so every ten seconds is noise.
func (p *pipelineStats) flush(log *slog.Logger, sessionID string, in *inputStats, now time.Time) {
	secs := now.Sub(p.windowStart).Seconds()
	inputs, injectAvg, injectMax := in.take()
	if p.frames == 0 && p.cursorOnly == 0 && inputs == 0 {
		*p = pipelineStats{windowStart: now}
		return
	}
	if secs <= 0 {
		secs = 1
	}
	log.Info("pipeline stats",
		"sessionId", sessionID,
		"windowSec", round1(secs),
		"fps", round1(float64(p.frames)/secs),
		"kbps", int64(float64(p.bytes*8)/secs/1000),
		"avgFrameKB", round1(safeDiv(float64(p.bytes), float64(p.frames))/1024),
		"keyframes", p.keyframes,
		"cursorUpdates", p.cursorOnly,
		"convertMsAvg", round1(p.convert.avgMs()), "convertMsMax", round1(p.convert.maxMs()),
		"encodeMsAvg", round1(p.encode.avgMs()), "encodeMsMax", round1(p.encode.maxMs()),
		"sendMsAvg", round1(p.send.avgMs()), "sendMsMax", round1(p.send.maxMs()),
		"captureToSendMsAvg", round1(p.captureToTx.avgMs()), "captureToSendMsMax", round1(p.captureToTx.maxMs()),
		"inputEvents", inputs,
		"injectMsAvg", round1(injectAvg), "injectMsMax", round1(injectMax),
	)
	*p = pipelineStats{windowStart: now}
}

// inputStats is the read pump's share: how many input events arrived and how long SendInput
// took. Guarded by its own mutex because the read pump and the encode pump run concurrently.
type inputStats struct {
	mu     sync.Mutex
	count  int
	inject stageTiming
}

func (s *inputStats) add(d time.Duration) {
	s.mu.Lock()
	s.count++
	s.inject.add(d)
	s.mu.Unlock()
}

// take returns the window's numbers and resets them.
func (s *inputStats) take() (count int, avgMs, maxMs float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count, avgMs, maxMs = s.count, s.inject.avgMs(), s.inject.maxMs()
	s.count, s.inject = 0, stageTiming{}
	return
}

func safeDiv(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }
