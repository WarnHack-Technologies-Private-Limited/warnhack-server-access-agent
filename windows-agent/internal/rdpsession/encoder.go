package rdpsession

import (
	"fmt"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/input"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/mfenc"
)

// mfEncoder adapts *mfenc.Encoder to the Encoder interface.
//
// The adapter exists for one method: mfenc has no keyframe-on-demand control, so
// ForceKeyframe has to report that rather than silently doing nothing.
type mfEncoder struct {
	enc *mfenc.Encoder
}

// NewMediaFoundationEncoder builds the production encoder.
//
// Must be called on the same OS thread that will drive it and close it — Media
// Foundation state is per-thread. encodePump holds runtime.LockOSThread for exactly this
// reason.
func NewMediaFoundationEncoder(width, height, fps int) (Encoder, error) {
	cfg := mfenc.DefaultConfig()
	cfg.Width = uint32(width)
	cfg.Height = uint32(height)
	if fps > 0 {
		cfg.FrameRate = uint32(fps)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("encoder config %dx%d@%d: %w", width, height, fps, err)
	}

	enc, err := mfenc.NewEncoder(cfg)
	if err != nil {
		return nil, err
	}
	return &mfEncoder{enc: enc}, nil
}

func (m *mfEncoder) Encode(nv12 []byte, pts time.Duration) ([]mfenc.Packet, error) {
	return m.enc.Encode(nv12, pts)
}

func (m *mfEncoder) Drain() ([]mfenc.Packet, error) {
	return m.enc.Drain()
}

// ForceKeyframe always reports that it cannot.
//
// Honest rather than convenient. The alternative implementations were both worse: doing
// nothing and returning nil would make REFRESH look honoured while a viewer waited up to
// a full keyframe interval to recover, and tearing down and rebuilding the encoder
// mid-stream to obtain an IDR is a change to the capture path that cannot be verified
// without Windows hardware. The gap is bounded — the configured keyframe spacing is the
// worst case — and visible in logs.
func (m *mfEncoder) ForceKeyframe() error {
	return ErrKeyframeOnDemandUnavailable
}

func (m *mfEncoder) Close() error {
	return m.enc.Close()
}

// WindowsInjector is the production Injector, backed by SendInput.
type WindowsInjector struct{}

func (WindowsInjector) Inject(events []input.Event, screen input.Screen) error {
	return input.Inject(events, screen)
}

// CurrentScreen reads the geometry of the desktop this process is attached to.
//
// It must be the helper's own session: session 0 reports a phantom resolution, so
// normalising viewer coordinates against it would put the pointer in the wrong place.
func (WindowsInjector) CurrentScreen() input.Screen {
	return input.CurrentScreen()
}

// SendSAS generates Ctrl+Alt+Del via the Windows SendSAS API. Works only because the capture
// helper runs as SYSTEM; from a normal user process SendSAS is a silent no-op.
func (WindowsInjector) SendSAS() error {
	return input.SendSAS()
}
