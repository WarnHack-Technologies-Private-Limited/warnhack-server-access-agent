// Package stack implements the ways to capture a desktop (capture.Stack).
//
// The parts that are not specific to a
// capture API — buffer pooling, frame pacing, the drop policy, error classification — live here
// once, behind a `source` interface. Each candidate supplies only its own way of getting pixels.
//
// That split also makes the interesting logic testable off Windows: the drop policy and the
// pooling are exercised against a fake source on the Linux CI runner, where a real desktop does
// not exist.
package stack

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
)

// bufferCount is how many frame buffers a stack cycles through.
//
// Three is the minimum that keeps a producer working while a consumer holds a frame: one being
// filled, one queued, one in the consumer's hands. Two would stall the producer every time the
// consumer took longer than a frame interval, turning a latency problem into a throughput one.
const bufferCount = 3

// sourceFrame is what a capture API reports about one frame it just wrote into a buffer.
type sourceFrame struct {
	// Stride is the byte offset between rows in the destination buffer, which is not
	// necessarily width*4.
	Stride int

	// CapturedAt should be as close as the API allows to when the compositor produced the
	// pixels, since it is what glass-to-glass latency is measured from.
	CapturedAt time.Time

	// Dirty lists changed regions. Empty means the whole frame changed.
	Dirty []capture.Rect

	// MouseOnly reports that only the pointer moved and the desktop image is unchanged. A
	// source that cannot tell leaves this false, which is the safe answer — it means the frame
	// is treated as real content.
	MouseOnly bool

	// Cursor carries a pointer visibility change or a new shape, when the source reported one.
	// Nil on almost every frame, and always nil for a source that does not track the pointer
	// (GDI). The runner forwards it to the viewer rather than drawing anything into the image.
	Cursor *capture.CursorUpdate
}

// source is one way of getting desktop pixels. Implemented per capture API.
//
// Next must write into dst and must not retain it. It returns errSourceTimeout when nothing has
// changed within the timeout, which is normal rather than a failure.
type source interface {
	Next(dst []byte, timeout time.Duration) (sourceFrame, error)
	BufferSize() int
	Info() capture.Info
	Close() error
}

// errSourceTimeout means the source had no new frame within the timeout.
var errSourceTimeout = errors.New("source timeout")

// runner turns a source into a capture.Stack.
type runner struct {
	name string

	// open builds the source. Deferred to Start rather than done at construction so that
	// Describe can name the candidate before it has been started, and so a failure to open
	// surfaces from Start where a caller expects it.
	open func(cfg capture.Config) (source, error)

	src    source
	info   capture.Info
	frames chan capture.Frame
	free   chan []byte

	mu      sync.Mutex
	err     error
	closed  bool
	cancel  context.CancelFunc
	stopped chan struct{}
}

// Start opens the source and begins capturing.
func (r *runner) Start(ctx context.Context, cfg capture.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return errors.New("stack is closed")
	}
	if r.src != nil {
		r.mu.Unlock()
		return errors.New("stack is already started")
	}
	r.mu.Unlock()

	src, err := r.open(cfg)
	if err != nil {
		return err
	}

	size := src.BufferSize()
	if size <= 0 {
		src.Close()
		return fmt.Errorf("%s: source reported a buffer size of %d", r.name, size)
	}

	r.mu.Lock()
	r.src = src
	r.info = src.Info()
	// Capacity one: a slow consumer must cost latency, not backpressure onto the compositor,
	// and a deeper queue would just hold staler frames.
	r.frames = make(chan capture.Frame, 1)
	r.free = make(chan []byte, bufferCount)
	r.stopped = make(chan struct{})
	for i := 0; i < bufferCount; i++ {
		r.free <- make([]byte, size)
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.mu.Unlock()

	go r.loop(runCtx, cfg)
	return nil
}

// Frames delivers captured frames.
func (r *runner) Frames() <-chan capture.Frame {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.frames
}

// Err returns why capture ended.
func (r *runner) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// Describe reports what is being captured. Before Start it carries only the candidate's name.
func (r *runner) Describe() capture.Info {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.info.Name == "" {
		return capture.Info{Name: r.name}
	}
	return r.info
}

// Close stops capture and releases resources. Idempotent.
func (r *runner) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	cancel := r.cancel
	stopped := r.stopped
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	// Wait for the loop to finish before closing the source: the loop is calling into it, and
	// releasing a COM interface underneath an in-flight call is a crash rather than an error.
	if stopped != nil {
		<-stopped
	}

	r.mu.Lock()
	src := r.src
	r.src = nil
	r.mu.Unlock()

	if src != nil {
		return src.Close()
	}
	return nil
}

// setErr records the first error only. Later errors are usually consequences of the first, and
// overwriting would replace the diagnosis with a symptom.
func (r *runner) setErr(err error) {
	r.mu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.mu.Unlock()
}

// loop is the capture goroutine.
func (r *runner) loop(ctx context.Context, cfg capture.Config) {
	defer close(r.stopped)
	defer close(r.frames)

	ticker := time.NewTicker(cfg.FrameInterval())
	defer ticker.Stop()

	var seq uint64

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		buf, ok := r.acquireBuffer(ctx)
		if !ok {
			return
		}

		sf, err := r.src.Next(buf, cfg.IdleTimeout)
		if err != nil {
			r.releaseBuffer(buf)
			if errors.Is(err, errSourceTimeout) {
				// Nothing changed. Normal on an idle desktop, and emphatically not a failure:
				// Desktop Duplication produces a frame only when the screen moves.
				continue
			}
			r.setErr(err)
			return
		}

		// A pointer-only update carries no new desktop image — the viewer tracks the pointer
		// locally, so re-encoding an identical picture for a mouse move would be pure waste. But
		// such a frame may still carry a cursor visibility change or a new shape, which must
		// reach the viewer. So a mouse-only frame is emitted only when it has a cursor update,
		// and then as a cursor-only frame the encode pump does not encode.
		if sf.MouseOnly && sf.Cursor == nil {
			r.releaseBuffer(buf)
			continue
		}

		seq++
		frame := capture.NewFrame(
			buf, r.info.Width, r.info.Height, sf.Stride,
			sf.CapturedAt, seq, sf.Dirty,
			func() { r.releaseBuffer(buf) },
		)
		frame.Cursor = sf.Cursor
		frame.CursorOnly = sf.MouseOnly

		r.emit(ctx, frame)
	}
}

// acquireBuffer takes a free buffer, dropping the queued frame if that is the only way to get
// one.
func (r *runner) acquireBuffer(ctx context.Context) ([]byte, bool) {
	select {
	case buf := <-r.free:
		return buf, true
	default:
	}

	// No buffer free, which means the consumer is behind. Reclaim the queued frame: dropping the
	// oldest keeps latency bounded, where waiting would let it grow without limit while the
	// picture stayed smooth — the worse failure for interactive use.
	select {
	case stale := <-r.frames:
		stale.Release()
	case <-ctx.Done():
		return nil, false
	}

	select {
	case buf := <-r.free:
		return buf, true
	case <-ctx.Done():
		return nil, false
	}
}

func (r *runner) releaseBuffer(buf []byte) {
	select {
	case r.free <- buf:
	default:
		// Cannot happen: free has capacity for every buffer. Dropping rather than blocking keeps
		// a bookkeeping mistake from deadlocking the capture loop.
	}
}

// emit queues a frame, dropping the older one if the consumer has not kept up.
func (r *runner) emit(ctx context.Context, frame capture.Frame) {
	select {
	case r.frames <- frame:
		return
	default:
	}

	select {
	case stale := <-r.frames:
		stale.Release()
	case <-ctx.Done():
		frame.Release()
		return
	}

	select {
	case r.frames <- frame:
	case <-ctx.Done():
		frame.Release()
	}
}
