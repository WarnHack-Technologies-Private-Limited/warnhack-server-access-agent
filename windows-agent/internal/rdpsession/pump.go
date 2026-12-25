package rdpsession

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/gorilla/websocket"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/encode"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/input"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/media"
)

// errSwitchOutput asks the orchestrator to rebuild the capture on a different monitor. Not a
// failure — the viewer chose another display — so it never reaches the control plane.
var errSwitchOutput = errors.New("viewer selected another display")

// maxCaptureEpochs bounds how many times a session rebuilds its capture. A desktop that keeps
// switching (a UAC prompt looping, a flapping RDP console) would otherwise rebuild forever; past
// this the session ends honestly rather than spinning.
const maxCaptureEpochs = 50

// encodePump drives capture → NV12 → H.264 → VIDEO frames, rebuilding the capture stack when the
// desktop switches (a UAC prompt or the lock screen takes over) or the viewer picks another
// monitor, so neither ends the session.
func (s *Session) encodePump(ctx context.Context) error {
	// Media Foundation is per-thread: the encoder must be created, used and closed on
	// one OS thread. Without this the goroutine can migrate between threads and the
	// encoder fails in ways that look random. Established by cmd/wh-encode-probe.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	stack := s.cfg.Stack

	for epoch := 0; ; epoch++ {
		err := s.runCaptureEpoch(ctx, stack)

		// A clean end (context cancelled, relay closed) or an un-rebuildable failure stops here.
		rebuild := false
		switch {
		case err == nil:
			return nil
		case errors.Is(err, errSwitchOutput):
			rebuild = true
		case errors.Is(err, capture.ErrDesktopSwitched), errors.Is(err, capture.ErrWrongDesktop):
			// The desktop moved out from under capture — a UAC prompt, the lock screen, a fast
			// user switch. The old design ended the session here; now it follows the switch.
			rebuild = s.cfg.RebuildStack != nil
		}
		if !rebuild {
			return err
		}
		if epoch+1 >= maxCaptureEpochs {
			s.reportError(media.ErrCategoryCaptureFailure, "desktop kept switching")
			return fmt.Errorf("capture rebuilt %d times without settling: %w", epoch+1, err)
		}

		// Tear down the old stack and build a fresh one on the current input desktop. A new
		// stack is required because the runner is not restartable, and the duplicator must be
		// recreated on the desktop that is now showing.
		_ = stack.Close()
		if s.cfg.ReattachDesktop != nil {
			if e := s.cfg.ReattachDesktop(); e != nil {
				s.log.Warn("could not reattach to the input desktop; capture may fail until it is restored",
					"sessionId", s.cfg.SessionID, "error", e.Error())
			}
		}
		ns, e := s.cfg.RebuildStack()
		if e != nil {
			s.reportError(media.ErrCategoryCaptureFailure, "could not rebuild capture")
			return fmt.Errorf("rebuild capture: %w", e)
		}
		stack = ns
		s.setActiveStack(stack)
		// Force a fresh CAPABILITY: the new desktop may be a different resolution, and the
		// viewer must reconfigure its decoder before the first frame of the new stream.
		s.mu.Lock()
		s.capabilitySent = false
		s.mu.Unlock()
		s.log.Info("rebuilding capture after a desktop change",
			"sessionId", s.cfg.SessionID, "epoch", epoch+1)
	}
}

// runCaptureEpoch runs one capture stack to completion: start, encode, and stream VIDEO until the
// desktop switches, the viewer picks another monitor, the relay closes, or the context ends.
func (s *Session) runCaptureEpoch(ctx context.Context, stack capture.Stack) error {
	output := s.currentOutput()
	if err := stack.Start(ctx, capture.Config{
		Output:         output,
		FPS:            s.cfg.FPS,
		WantDirtyRects: true,
	}); err != nil {
		s.reportError(media.ErrCategoryCaptureFailure, "capture start failed")
		return fmt.Errorf("start capture: %w", err)
	}
	// Deliberately no `defer stack.Close()` here. The orchestrator (encodePump) closes a stack
	// before rebuilding it, and Run's defer closes the final one; closing here too would double
	// close the stack the orchestrator is about to replace.

	info := stack.Describe()
	s.mu.Lock()
	s.outputLeft, s.outputTop = int32(info.DesktopX), int32(info.DesktopY)
	s.mu.Unlock()

	// H.264 requires even dimensions. Rounding down rather than up keeps the encoded
	// image inside the captured one, so no row is read past the end of the frame.
	encW, encH := info.Width&^1, info.Height&^1
	if encW <= 0 || encH <= 0 {
		s.reportError(media.ErrCategoryCaptureFailure, "capture reported no usable surface")
		return fmt.Errorf("capture surface is %dx%d", info.Width, info.Height)
	}

	enc, err := s.cfg.NewEncoder(encW, encH, s.cfg.FPS)
	if err != nil {
		s.reportError(media.ErrCategoryEncodeFailure, "encoder unavailable")
		return fmt.Errorf("create encoder: %w", err)
	}
	defer func() { _ = enc.Close() }()

	// CAPABILITY goes out once, before the first VIDEO frame, so the viewer can
	// configure its decoder before any bitstream arrives.
	if err := s.sendCapability(info, encW, encH); err != nil {
		return err
	}

	// One reusable NV12 buffer for the whole session. Allocating per frame at 30 fps
	// would hand the garbage collector 30 multi-megabyte buffers a second.
	nv12 := make([]byte, encode.NV12Size(encW, encH))

	start := time.Now()
	var lastSequence uint64
	frames := stack.Frames()

	// Per-stage timings, logged every statsInterval and when this capture run ends, so a slow
	// session names the stage that is slow (see stats.go).
	stats := newPipelineStats(start)
	statsTick := time.NewTicker(statsInterval)
	defer statsTick.Stop()
	defer func() { stats.flush(s.log, s.cfg.SessionID, &s.inStats, time.Now()) }()

	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-statsTick.C:
			stats.flush(s.log, s.cfg.SessionID, &s.inStats, now)
		case <-s.rebuildCh:
			// The viewer picked another monitor. End this epoch so the orchestrator rebuilds
			// on the chosen output; currentOutput already holds the new index.
			return errSwitchOutput
		case frame, ok := <-frames:
			if !ok {
				// The channel closes when capture ends; Err is only meaningful now.
				if err := stack.Err(); err != nil {
					if errors.Is(err, capture.ErrDesktopSwitched) ||
						errors.Is(err, capture.ErrWrongDesktop) {
						// Not a fault to report as capture-failure: the desktop moved
						// (a UAC prompt, a lock screen). The session ends and the
						// caller builds a fresh stack.
						s.log.Info("capture ended because the desktop switched",
							"sessionId", s.cfg.SessionID)
						return err
					}
					s.reportError(media.ErrCategoryCaptureFailure, "capture stopped")
					return fmt.Errorf("capture: %w", err)
				}
				return nil
			}

			// Sequence gaps mean the producer dropped frames because this loop fell
			// behind. Counted rather than treated as an error: dropping video under
			// load is the correct behaviour, and the count is what makes it visible.
			if lastSequence != 0 && frame.Sequence > lastSequence+1 {
				s.addDropped(frame.Sequence - lastSequence - 1)
			}
			lastSequence = frame.Sequence

			// A pointer update rides on the frame. Send it first, before the image: the
			// cursor shape should land no later than the frame it belongs to. Infrequent,
			// so the extra write costs nothing on a normal frame.
			if frame.Cursor != nil {
				if err := s.sendCursor(frame.Cursor); err != nil {
					frame.Release()
					return err
				}
			}

			// A cursor-only frame carries a stale image (only the pointer changed), so there
			// is nothing to encode. Release and move on.
			if frame.CursorOnly {
				stats.cursorOnly++
				frame.Release()
				continue
			}

			// A REFRESH asks for a keyframe. The encoder is told here, on the capture thread
			// that owns it, rather than from the read pump — Media Foundation is per-thread.
			if s.takeKeyframeRequest() {
				if err := enc.ForceKeyframe(); err != nil {
					// Not fatal: the stream still recovers at the next scheduled keyframe.
					// Logged once by handleRefresh; nothing more to do here.
					_ = err
				}
			}

			// Copy what is needed before releasing, then release before encoding.
			// Holding a capture buffer across an encode starves the duplicator of
			// buffers and stalls capture.
			capturedAt := frame.CapturedAt
			t0 := time.Now()
			convErr := encode.BGRAToNV12(nv12, frame.Pixels, encW, encH, frame.Stride)
			frame.Release()
			stats.convert.add(time.Since(t0))

			if convErr != nil {
				s.reportError(media.ErrCategoryEncodeFailure, "pixel conversion failed")
				return fmt.Errorf("convert frame: %w", convErr)
			}

			t1 := time.Now()
			packets, err := enc.Encode(nv12, time.Since(start))
			stats.encode.add(time.Since(t1))
			if err != nil {
				s.reportError(media.ErrCategoryEncodeFailure, "encode failed")
				return fmt.Errorf("encode: %w", err)
			}

			for _, pkt := range packets {
				t2 := time.Now()
				if err := s.sendVideo(pkt.Data, pkt.Keyframe, encW, encH, capturedAt); err != nil {
					return err
				}
				stats.send.add(time.Since(t2))
				stats.packets++
				stats.bytes += int64(len(pkt.Data))
				if pkt.Keyframe {
					stats.keyframes++
				}
			}
			if len(packets) > 0 {
				stats.frames++
				stats.captureToTx.add(time.Since(capturedAt))
			}
		}
	}
}

// handleClipboard writes clipboard text the viewer sent onto the remote desktop's clipboard, so
// a paste on the remote side gets what the user copied locally.
func (s *Session) handleClipboard(payload []byte) {
	if s.cfg.Clipboard == nil {
		return
	}
	text := media.DecodeClipboard(payload)
	if err := s.cfg.Clipboard.SetText(text); err != nil {
		s.log.Warn("could not set the remote clipboard", "sessionId", s.cfg.SessionID, "error", err.Error())
		s.reportError(media.ErrCategoryClipboardWriteFailed, "clipboard write failed")
		return
	}
	// Remember the sequence this write produced, so the watcher does not bounce it straight back
	// to the viewer as if the remote had copied it.
	s.mu.Lock()
	s.clipboardSetSeq = s.cfg.Clipboard.SequenceNumber()
	s.mu.Unlock()
}

// watchClipboard polls the remote clipboard and forwards a change to the viewer.
//
// Polling, not an event listener: a listener needs a hidden message window and a message loop in
// the capture helper, which is a lot of surface for a feature that tolerates a half-second lag.
// The sequence number makes the poll cheap — the contents are read only when it actually moved.
func (s *Session) watchClipboard(ctx context.Context) {
	cb := s.cfg.Clipboard
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	last := cb.SequenceNumber()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		seq := cb.SequenceNumber()
		if seq == last {
			continue
		}
		last = seq

		// Skip the change our own SetText produced for a viewer paste, or the clipboard would
		// ping-pong between the two sides.
		s.mu.Lock()
		mine := seq == s.clipboardSetSeq
		s.mu.Unlock()
		if mine {
			continue
		}

		text, err := cb.GetText()
		if err != nil || text == "" {
			continue
		}
		if err := s.write(media.EncodeClipboard(text)); err != nil {
			s.log.Debug("could not forward the remote clipboard", "sessionId", s.cfg.SessionID, "error", err.Error())
		}
	}
}

// currentOutput reports the monitor index the next capture epoch should use.
func (s *Session) currentOutput() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.desiredOutput
}

// setActiveStack records the stack the running epoch owns, so Run's defer closes the live one.
func (s *Session) setActiveStack(stack capture.Stack) {
	s.mu.Lock()
	s.activeStack = stack
	s.mu.Unlock()
}

// handleDisplaySelect records a monitor choice and wakes the encode pump to rebuild on it.
//
// A no-op when the index is unchanged or the build cannot rebuild (no RebuildStack), so a viewer
// clicking the current monitor does not needlessly tear the stream down.
func (s *Session) handleDisplaySelect(idx int) {
	if idx < 0 {
		idx = 0
	}
	if s.cfg.RebuildStack == nil {
		return
	}
	s.mu.Lock()
	changed := idx != s.desiredOutput
	s.desiredOutput = idx
	s.mu.Unlock()
	if !changed {
		return
	}
	s.log.Info("viewer selected a display", "sessionId", s.cfg.SessionID, "output", idx)
	select {
	case s.rebuildCh <- struct{}{}:
	default:
		// A rebuild is already pending; it will pick up the new desiredOutput.
	}
}

func (s *Session) sendCapability(info capture.Info, w, h int) error {
	s.mu.Lock()
	already := s.capabilitySent
	s.capabilitySent = true
	s.mu.Unlock()
	if already {
		return nil
	}

	name := info.Name
	if name == "" {
		name = "mediafoundation-h264"
	}
	displays := info.DisplayCount
	if displays < 1 {
		displays = 1
	}
	if displays > 255 {
		displays = 255
	}
	raw := media.EncodeCapability(media.Capability{
		HardwareEncoder: info.AcceleratedCapture,
		Width:           uint16(w),
		Height:          uint16(h),
		TargetFPS:       uint8(s.cfg.FPS),
		DisplayCount:    uint8(displays),
		EncoderName:     name,
	})
	if err := s.write(raw); err != nil {
		return fmt.Errorf("send CAPABILITY: %w", err)
	}
	return nil
}

func (s *Session) sendVideo(bitstream []byte, keyframe bool, w, h int, capturedAt time.Time) error {
	raw := media.EncodeVideo(media.Video{
		Keyframe:   keyframe,
		Width:      uint16(w),
		Height:     uint16(h),
		CapturedAt: capturedAt,
		Bitstream:  bitstream,
	})
	if err := s.write(raw); err != nil {
		return fmt.Errorf("send VIDEO: %w", err)
	}
	s.mu.Lock()
	s.framesSent++
	s.mu.Unlock()
	return nil
}

// readPump consumes viewer traffic forwarded by the relay.
func (s *Session) readPump(ctx context.Context, conn *websocket.Conn) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// The relay closes with 4102 when the viewer left cleanly (Disconnect, tab closed)
			// and 4104 when the control plane ended the session. Both are the session ending as
			// intended; reporting them as relay-failure filled the log and the status report
			// with failures for every ordinary disconnect.
			if websocket.IsCloseError(err, relayClosePeerClosed, relayCloseTerminated, websocket.CloseNormalClosure) {
				s.log.Info("relay closed the session", "sessionId", s.cfg.SessionID, "reason", err.Error())
				s.mu.Lock()
				s.orderlyClose = true
				s.mu.Unlock()
				return nil
			}
			return fmt.Errorf("relay read: %w", err)
		}
		if msgType != websocket.BinaryMessage {
			continue
		}

		frame, err := media.Decode(data)
		if err != nil {
			if errors.Is(err, media.ErrTypeOutOfBand) {
				// A frame type outside 0x20-0x2F means bytes from another protocol
				// reached this decoder. That is a protocol violation and the connection
				// closes, per the media protocol document.
				s.reportError(media.ErrCategoryProtocolViolation, "frame type outside the media band")
				return fmt.Errorf("protocol violation: %w", err)
			}
			s.reportError(media.ErrCategoryDecodeFailure, "undecodable frame")
			continue
		}

		if err := s.handleFrame(frame); err != nil {
			if errors.Is(err, errRelayClosed) {
				// An orderly close, not a failure. The session reports "ended" rather
				// than "failed", so the user is not shown an error for a disconnect the
				// platform itself initiated.
				return nil
			}
			return err
		}
	}
}

// Relay WebSocket close codes for an intended end, from the relay's wsconn.closeCodeFor.
const (
	relayClosePeerClosed = 4102
	relayCloseTerminated = 4104
)

// errRelayClosed signals that the relay ended the session in an orderly way.
//
// Unexported: it never leaves this package, because outside it the distinction is just
// "the session finished".
var errRelayClosed = errors.New("relay closed the session")

// handleFrame dispatches one inbound media frame. A returned error ends the session.
func (s *Session) handleFrame(frame *media.Frame) error {
	switch frame.Type {
	case media.TypeInput:
		s.handleInput(frame.Payload)

	case media.TypeLatencyProbe:
		s.handleLatencyProbe(frame.Payload)

	case media.TypeRefresh:
		s.handleRefresh()

	case media.TypeSessionControl:
		reason, detail, err := media.DecodeSessionControl(frame.Payload)
		if err != nil {
			return fmt.Errorf("relay closed the session with an unreadable reason: %w", err)
		}
		// The relay ends the session, including when the control plane revokes
		// authorization mid-stream. A distinct sentinel rather than a nil return: nil
		// would leave the read loop running and the agent would keep encoding for a
		// session the platform considers over.
		s.log.Info("relay ended the session",
			"sessionId", s.cfg.SessionID, "reason", reason, "detail", detail)
		s.mu.Lock()
		s.orderlyClose = true
		s.mu.Unlock()
		return errRelayClosed

	case media.TypeDisplaySelect:
		idx, err := media.DecodeDisplaySelect(frame.Payload)
		if err != nil {
			s.reportError(media.ErrCategoryDecodeFailure, "unreadable display select")
			return nil
		}
		s.handleDisplaySelect(int(idx))

	case media.TypeClipboard:
		s.handleClipboard(frame.Payload)

	case media.TypeResolutionRequest:
		w, h, err := media.DecodeResolutionRequest(frame.Payload)
		if err != nil {
			s.reportError(media.ErrCategoryDecodeFailure, "unreadable resolution request")
			return nil
		}
		// Honouring this means changing the Windows display mode, and that is
		// limited to what the computer offers; a cloud server may offer nothing above
		// 1280x1024. Acknowledged and logged rather than
		// silently ignored; matching is still to be done.
		s.log.Info("viewer requested a resolution change; not applied",
			"sessionId", s.cfg.SessionID, "width", w, "height", h)

	case media.TypeQualitySet:
		// In the protocol, but not supported yet. Listed explicitly so it is recognised and
		// ignored rather than answered with unknown-frame-type, which would tell the viewer
		// the agent does not know the frame at all.
		s.log.Debug("ignoring a frame this version does not support", "type", media.TypeName(frame.Type))

	default:
		// Unknown but inside the band: discard, keep the session open, reply with the
		// offending value. Closing here would turn a viewer sending one unrecognised
		// frame into a dropped desktop.
		s.reportError(media.ErrCategoryUnknownFrameType, fmt.Sprintf("0x%02x", frame.Type))
	}
	return nil
}

func (s *Session) handleInput(payload []byte) {
	in, err := media.DecodeInput(payload)
	if err != nil {
		s.reportError(media.ErrCategoryDecodeFailure, "unreadable input frame")
		return
	}
	if s.cfg.Injector == nil {
		s.reportError(media.ErrCategoryInputInjectionFailed, "no injector")
		return
	}

	// The secure attention sequence is not injectable; the agent generates it via SendSAS.
	if in.Type == media.InputSAS {
		if err := s.cfg.Injector.SendSAS(); err != nil {
			s.log.Warn("SendSAS failed", "sessionId", s.cfg.SessionID, "error", err.Error())
			s.reportError(media.ErrCategoryInputInjectionFailed, "secure attention sequence refused")
		}
		return
	}

	screen := s.cfg.Injector.CurrentScreen()
	s.mu.Lock()
	left, top := s.outputLeft, s.outputTop
	s.mu.Unlock()

	// Coordinates widen from uint16 on the wire to int32 for the Windows API, then move
	// from the captured output's space into the virtual desktop's.
	x, y := screen.FromCapture(int32(in.X), int32(in.Y), left, top)
	ev := input.Event{
		Type:       input.EventType(in.Type),
		VirtualKey: in.VirtualKey,
		Down:       in.Down,
		X:          x,
		Y:          y,
		Button:     input.Button(in.Button),
		DX:         in.DX,
		DY:         in.DY,
	}

	// A slice of one: Inject takes a batch, and coalescing is the viewer's job for
	// motion and scroll, so a single event per frame is the normal case.
	t0 := time.Now()
	err = s.cfg.Injector.Inject([]input.Event{ev}, screen)
	s.inStats.add(time.Since(t0))
	if err != nil {
		// Not fatal. A rejected keystroke should not end a desktop session; the viewer
		// is told and the session continues.
		s.reportError(media.ErrCategoryInputInjectionFailed, "injection rejected")
	}
}

func (s *Session) handleLatencyProbe(payload []byte) {
	recv := time.Now()
	probe, err := media.DecodeLatencyProbe(payload)
	if err != nil {
		s.reportError(media.ErrCategoryDecodeFailure, "unreadable latency probe")
		return
	}
	// agentRecv and agentSend are both reported so the viewer can separate host
	// processing delay from network round-trip time. Collapsing them into one value
	// would make a slow host indistinguishable from a slow network.
	raw := media.EncodeLatencyAck(probe.Nonce, probe.ViewerSentMs, recv, time.Now())
	if err := s.write(raw); err != nil {
		s.log.Warn("could not answer a latency probe", "error", err.Error())
	}
}

func (s *Session) handleRefresh() {
	// Requested behaviour is a keyframe within 200 ms. The Media Foundation encoder is
	// configured with a maximum keyframe spacing and exposes no on-demand control, so
	// the request is satisfied by the next scheduled keyframe instead. Logged once per
	// session: repeating it per REFRESH would bury the rest of the session's logs.
	s.mu.Lock()
	logged := s.keyframeGapLogged
	s.keyframeGapLogged = true
	s.keyframeRequested = true
	s.mu.Unlock()

	if !logged {
		s.log.Warn("REFRESH requested; asking the encoder for a keyframe. If this build's "+
			"encoder cannot force one, the viewer recovers at the next scheduled keyframe instead",
			"sessionId", s.cfg.SessionID)
	}
}

// takeKeyframeRequest reports whether a REFRESH has asked for a keyframe since the last call,
// and clears the request. Called by the encode pump, which owns the encoder.
func (s *Session) takeKeyframeRequest() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keyframeRequested {
		s.keyframeRequested = false
		return true
	}
	return false
}

// sendCursor forwards a pointer update to the viewer.
func (s *Session) sendCursor(cu *capture.CursorUpdate) error {
	c := media.Cursor{
		VisibleValid: cu.VisibleValid,
		Visible:      cu.Visible,
	}
	if cu.Shape != nil {
		c.HasShape = true
		c.Width = uint16(cu.Shape.Width)
		c.Height = uint16(cu.Shape.Height)
		c.HotX = uint16(cu.Shape.HotX)
		c.HotY = uint16(cu.Shape.HotY)
		c.RGBA = cu.Shape.RGBA
	}
	if err := s.write(media.EncodeCursor(c)); err != nil {
		return fmt.Errorf("send CURSOR: %w", err)
	}
	return nil
}

// reportError sends an ERROR frame, best effort.
//
// A failure to report an error is not itself worth failing the session over, so this
// swallows write errors after logging — the connection is already in trouble and the
// caller's own error is the one that matters.
func (s *Session) reportError(category byte, detail string) {
	if err := s.write(media.EncodeError(category, detail)); err != nil {
		s.log.Debug("could not send an ERROR frame",
			"category", category, "error", err.Error())
	}
}

func (s *Session) addDropped(n uint64) {
	s.mu.Lock()
	s.framesDropped += n
	s.mu.Unlock()
}
