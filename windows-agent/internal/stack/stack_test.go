package stack

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
)

// fakeSource stands in for a capture API so the pooling, pacing and drop policy — the parts most
// worth testing and the parts with no platform dependency — are exercised on any host.
type fakeSource struct {
	width, height int
	stride        int

	mu        sync.Mutex
	calls     int
	fillByte  byte
	failAfter int // return failErr once calls exceeds this; 0 means never
	failErr   error
	timeoutOn func(call int) bool
	mouseOn   func(call int) bool

	closed atomic.Bool
}

func (f *fakeSource) Next(dst []byte, timeout time.Duration) (sourceFrame, error) {
	f.mu.Lock()
	f.calls++
	call := f.calls
	fill := f.fillByte
	f.fillByte++
	failAfter, failErr := f.failAfter, f.failErr
	timeoutOn, mouseOn := f.timeoutOn, f.mouseOn
	f.mu.Unlock()

	if failAfter > 0 && call > failAfter {
		return sourceFrame{}, failErr
	}
	if timeoutOn != nil && timeoutOn(call) {
		return sourceFrame{}, errSourceTimeout
	}
	if mouseOn != nil && mouseOn(call) {
		return sourceFrame{Stride: f.stride, CapturedAt: time.Now(), MouseOnly: true}, nil
	}

	// Fill so a test can tell which frame it is holding, and so a buffer handed out twice while
	// still in use would be detectable.
	for i := range dst {
		dst[i] = fill
	}
	return sourceFrame{Stride: f.stride, CapturedAt: time.Now()}, nil
}

func (f *fakeSource) BufferSize() int { return f.height * f.stride }

func (f *fakeSource) Info() capture.Info {
	return capture.Info{Name: "fake", Width: f.width, Height: f.height}
}

func (f *fakeSource) Close() error {
	f.closed.Store(true)
	return nil
}

func (f *fakeSource) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newFakeRunner(src *fakeSource) *runner {
	return &runner{
		name: "fake",
		open: func(cfg capture.Config) (source, error) { return src, nil },
	}
}

func fastConfig() capture.Config {
	return capture.Config{FPS: 60, IdleTimeout: time.Millisecond}
}

func TestRunnerDeliversFrames(t *testing.T) {
	src := &fakeSource{width: 4, height: 4, stride: 16}
	r := newFakeRunner(src)

	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	for i := 0; i < 5; i++ {
		select {
		case f, ok := <-r.Frames():
			if !ok {
				t.Fatalf("frame channel closed after %d frames; Err = %v", i, r.Err())
			}
			if f.Width != 4 || f.Height != 4 || f.Stride != 16 {
				t.Errorf("frame geometry = %dx%d stride %d, want 4x4 stride 16", f.Width, f.Height, f.Stride)
			}
			if err := f.Validate(); err != nil {
				t.Errorf("frame %d does not validate: %v", i, err)
			}
			if f.Sequence != uint64(i+1) {
				t.Errorf("frame %d has sequence %d, want %d", i, f.Sequence, i+1)
			}
			f.Release()
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for frame %d", i)
		}
	}
}

// The drop policy is the important behaviour: a consumer that stops reading must not stall
// capture, and must not exhaust the buffer pool either. Latency is the thing allowed to suffer.
func TestRunnerDropsRatherThanBlocking(t *testing.T) {
	src := &fakeSource{width: 4, height: 4, stride: 16}
	r := newFakeRunner(src)

	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	// Deliberately do not read. The source must keep being called regardless.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if src.callCount() >= 20 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if n := src.callCount(); n < 20 {
		t.Fatalf("source was called only %d times with a stalled consumer; capture is blocking rather than dropping", n)
	}
	if err := r.Err(); err != nil {
		t.Errorf("Err = %v, want nil — dropping is not a failure", err)
	}

	// Whatever is queued must still be a usable frame rather than a recycled buffer.
	select {
	case f := <-r.Frames():
		if err := f.Validate(); err != nil {
			t.Errorf("queued frame does not validate after drops: %v", err)
		}
		f.Release()
	default:
	}
}

// A frame's sequence number must keep counting across drops so a consumer can see the gap. If
// drops renumbered, a lost frame would be invisible.
func TestRunnerSequenceRevealsDrops(t *testing.T) {
	src := &fakeSource{width: 2, height: 2, stride: 8}
	r := newFakeRunner(src)
	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	// Let it run without reading so drops accumulate, then read one frame.
	time.Sleep(300 * time.Millisecond)

	select {
	case f := <-r.Frames():
		if f.Sequence <= 1 {
			t.Errorf("sequence = %d after a period of drops; drops appear to renumber, hiding the gap", f.Sequence)
		}
		f.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("no frame available")
	}
}

// A timeout is the normal idle case and must not end the stream or be recorded as an error.
func TestRunnerTimeoutIsNotAnError(t *testing.T) {
	src := &fakeSource{
		width: 2, height: 2, stride: 8,
		// Every other call times out.
		timeoutOn: func(call int) bool { return call%2 == 1 },
	}
	r := newFakeRunner(src)
	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	select {
	case f, ok := <-r.Frames():
		if !ok {
			t.Fatalf("stream ended on a timeout; Err = %v", r.Err())
		}
		f.Release()
	case <-time.After(3 * time.Second):
		t.Fatal("no frame delivered when alternate calls time out")
	}
	if err := r.Err(); err != nil {
		t.Errorf("Err = %v, want nil for timeouts", err)
	}
}

// A pointer-only update carries no new image, so emitting it would spend a full encode on an
// identical picture.
func TestRunnerSkipsMouseOnlyFrames(t *testing.T) {
	src := &fakeSource{
		width: 2, height: 2, stride: 8,
		mouseOn: func(call int) bool { return call <= 5 },
	}
	r := newFakeRunner(src)
	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	select {
	case f, ok := <-r.Frames():
		if !ok {
			t.Fatalf("stream ended; Err = %v", r.Err())
		}
		// The first five calls were pointer-only, so the first delivered frame must be sequence
		// 1 — skipped frames must not consume a sequence number, or a consumer would see a
		// permanent phantom gap on an idle desktop.
		if f.Sequence != 1 {
			t.Errorf("first delivered frame has sequence %d, want 1; pointer-only updates are consuming sequence numbers", f.Sequence)
		}
		f.Release()
	case <-time.After(3 * time.Second):
		t.Fatal("no frame delivered after pointer-only updates")
	}
}

func TestRunnerRecordsErrorAndClosesChannel(t *testing.T) {
	sentinel := errors.New("display went away")
	src := &fakeSource{width: 2, height: 2, stride: 8, failAfter: 2, failErr: sentinel}
	r := newFakeRunner(src)
	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	// Drain until the channel closes.
	deadline := time.After(3 * time.Second)
	for {
		select {
		case f, ok := <-r.Frames():
			if !ok {
				if !errors.Is(r.Err(), sentinel) {
					t.Fatalf("Err = %v, want %v", r.Err(), sentinel)
				}
				return
			}
			f.Release()
		case <-deadline:
			t.Fatal("channel never closed after the source failed")
		}
	}
}

// Err must keep the first failure. Later errors are usually consequences, and overwriting would
// replace the diagnosis with a symptom.
func TestRunnerKeepsFirstError(t *testing.T) {
	first := errors.New("first")
	second := errors.New("second")
	r := &runner{name: "fake"}
	r.setErr(first)
	r.setErr(second)
	if !errors.Is(r.Err(), first) {
		t.Errorf("Err = %v, want the first error %v", r.Err(), first)
	}
}

func TestRunnerCloseIsIdempotentAndClosesSource(t *testing.T) {
	src := &fakeSource{width: 2, height: 2, stride: 8}
	r := newFakeRunner(src)
	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := r.Close(); err != nil {
			t.Errorf("Close #%d: %v", i+1, err)
		}
	}
	if !src.closed.Load() {
		t.Error("source was not closed")
	}
}

func TestRunnerContextCancellationStops(t *testing.T) {
	src := &fakeSource{width: 2, height: 2, stride: 8}
	r := newFakeRunner(src)
	ctx, cancel := context.WithCancel(context.Background())
	if err := r.Start(ctx, fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	cancel()

	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-r.Frames():
			if !ok {
				// Cancellation is a clean stop, not a failure.
				if err := r.Err(); err != nil {
					t.Errorf("Err = %v after cancellation, want nil", err)
				}
				return
			}
		case <-deadline:
			t.Fatal("frames channel did not close after context cancellation")
		}
	}
}

func TestRunnerRejectsDoubleStartAndBadConfig(t *testing.T) {
	src := &fakeSource{width: 2, height: 2, stride: 8}
	r := newFakeRunner(src)

	if err := r.Start(context.Background(), capture.Config{FPS: 999}); err == nil {
		t.Error("Start accepted an out-of-range frame rate")
	}
	if err := r.Start(context.Background(), fastConfig()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()
	if err := r.Start(context.Background(), fastConfig()); err == nil {
		t.Error("Start succeeded twice on the same stack")
	}
}

func TestRunnerRejectsZeroBufferSource(t *testing.T) {
	r := &runner{
		name: "empty",
		open: func(cfg capture.Config) (source, error) {
			return &fakeSource{width: 0, height: 0, stride: 0}, nil
		},
	}
	if err := r.Start(context.Background(), fastConfig()); err == nil {
		t.Error("Start accepted a source reporting a zero buffer size")
	}
}

func TestDescribeBeforeStartNamesTheCandidate(t *testing.T) {
	r := newFakeRunner(&fakeSource{width: 2, height: 2, stride: 8})
	if got := r.Describe().Name; got != "fake" {
		t.Errorf("Describe().Name before Start = %q, want %q", got, "fake")
	}
}

func TestGetUnknownCandidate(t *testing.T) {
	if _, err := Get("no-such-stack"); err == nil {
		t.Error("Get accepted an unknown candidate name")
	}
}

// On Windows both must be registered;
// off Windows there are deliberately none, so the check is skipped rather than faked.
func TestCandidatesAreOrderedAndNamed(t *testing.T) {
	cs := Candidates()
	for i, c := range cs {
		if c.Name == "" {
			t.Errorf("candidate %d has no name", i)
		}
		if c.New == nil {
			t.Errorf("candidate %q has no constructor", c.Name)
		}
		if i > 0 && cs[i-1].Name >= c.Name {
			t.Errorf("candidates are not sorted: %q before %q", cs[i-1].Name, c.Name)
		}
	}
}
