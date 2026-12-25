//go:build windows

package status

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PipeName is where the service publishes its state.
const PipeName = `\\.\pipe\WarnHackAgentStatus`

// pipeSDDL: SYSTEM and Administrators have full access; interactively signed-in users may
// only READ. Reading is all a tray does, and without write access (which includes the right
// to create pipe instances) a user process cannot stand up a rogue server on this name.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)"

const (
	pipeRejectRemoteClients = 0x00000008 // PIPE_REJECT_REMOTE_CLIENTS
	pipeBufferSize          = 64 << 10
	// writeTimeout drops a tray that stops reading, so a hung tray cannot pin a goroutine.
	writeTimeout = 5 * time.Second
	// keepalive resends the state now and then, which is how a vanished tray is noticed.
	keepalive = 30 * time.Second
)

var (
	kernel32                        = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeClientSessionId = kernel32.NewProc("GetNamedPipeClientSessionId")
	procGetNamedPipeServerSessionId = kernel32.NewProc("GetNamedPipeServerSessionId")
)

// Serve publishes the hub on PipeName until ctx is cancelled.
//
// Overlapped I/O throughout: it is what lets a pending connect or a write to a stalled tray
// be abandoned on shutdown or timeout, which blocking calls on a pipe cannot be.
func Serve(ctx context.Context, hub *Hub, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return fmt.Errorf("pipe security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))

	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return fmt.Errorf("create stop event: %w", err)
	}
	defer windows.CloseHandle(stop)
	go func() {
		<-ctx.Done()
		_ = windows.SetEvent(stop)
	}()

	name, _ := windows.UTF16PtrFromString(PipeName)
	var wg sync.WaitGroup
	defer wg.Wait()

	for first := true; ctx.Err() == nil; first = false {
		flags := uint32(windows.PIPE_ACCESS_OUTBOUND | windows.FILE_FLAG_OVERLAPPED)
		if first {
			// Fails if anything already owns the name, rather than sharing it with a squatter.
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
		}
		h, err := windows.CreateNamedPipe(name, flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT|pipeRejectRemoteClients,
			windows.PIPE_UNLIMITED_INSTANCES, pipeBufferSize, 0, 0, sa)
		if err != nil {
			return fmt.Errorf("create status pipe: %w", err)
		}
		if err := connect(h, stop); err != nil {
			windows.CloseHandle(h)
			if ctx.Err() != nil {
				return nil
			}
			log.Debug("status pipe connect failed", "error", err.Error())
			continue
		}

		var winSession uint32
		if r, _, callErr := procGetNamedPipeClientSessionId.Call(uintptr(h), uintptr(unsafe.Pointer(&winSession))); r == 0 {
			log.Debug("status pipe client session unknown; dropping it", "error", callErr.Error())
			_ = windows.DisconnectNamedPipe(h)
			windows.CloseHandle(h)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveClient(ctx, h, stop, hub.Subscribe(winSession), hub, log)
		}()
	}
	return nil
}

// connect waits for a tray to connect, or for stop.
func connect(h, stop windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov := windows.Overlapped{HEvent: ev}

	err = windows.ConnectNamedPipe(h, &ov)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return err
	}
	which, err := windows.WaitForMultipleObjects([]windows.Handle{ev, stop}, false, windows.INFINITE)
	if err != nil || which != windows.WAIT_OBJECT_0 {
		_ = windows.CancelIoEx(h, &ov)
		var n uint32
		_ = windows.GetOverlappedResult(h, &ov, &n, true)
		return errors.New("stopped")
	}
	var n uint32
	return windows.GetOverlappedResult(h, &ov, &n, false)
}

func serveClient(ctx context.Context, h, stop windows.Handle, sub *Subscription, hub *Hub, log *slog.Logger) {
	defer func() {
		hub.Unsubscribe(sub)
		_ = windows.DisconnectNamedPipe(h)
		windows.CloseHandle(h)
	}()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return
	}
	defer windows.CloseHandle(ev)

	tick := time.NewTicker(keepalive)
	defer tick.Stop()
	for {
		var msgs []Message
		select {
		case <-ctx.Done():
			return
		case <-sub.Wake():
			msgs = sub.Drain()
		case <-tick.C:
			snap := hub.Snapshot(sub.WinSession())
			msgs = []Message{{Kind: "state", State: &snap}}
		}
		for _, m := range msgs {
			line, err := json.Marshal(m)
			if err != nil {
				continue
			}
			if err := writeTimed(h, ev, stop, append(line, '\n')); err != nil {
				log.Debug("status pipe client gone", "winSession", sub.WinSession(), "error", err.Error())
				return
			}
		}
	}
}

func writeTimed(h, ev, stop windows.Handle, b []byte) error {
	_ = windows.ResetEvent(ev)
	ov := windows.Overlapped{HEvent: ev}
	var n uint32
	err := windows.WriteFile(h, b, &n, &ov)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	which, werr := windows.WaitForMultipleObjects([]windows.Handle{ev, stop}, false, uint32(writeTimeout/time.Millisecond))
	if werr != nil || which != windows.WAIT_OBJECT_0 {
		_ = windows.CancelIoEx(h, &ov)
		_ = windows.GetOverlappedResult(h, &ov, &n, true)
		return errors.New("write timed out or stopped")
	}
	return windows.GetOverlappedResult(h, &ov, &n, false)
}

// Client reads the service's stream. Used by the tray.
type Client struct {
	h windows.Handle
	r *bufio.Reader
}

// ErrNotService means something other than the agent service answered on the pipe name.
var ErrNotService = errors.New("the status pipe is not served from session 0")

// Dial connects to the service.
func Dial() (*Client, error) {
	name, _ := windows.UTF16PtrFromString(PipeName)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	// Only services live in session 0, so a server elsewhere is an impostor feeding the
	// tray a made-up state.
	var sid uint32
	if r, _, callErr := procGetNamedPipeServerSessionId.Call(uintptr(h), uintptr(unsafe.Pointer(&sid))); r == 0 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("pipe server session: %w", callErr)
	}
	if sid != 0 {
		windows.CloseHandle(h)
		return nil, ErrNotService
	}
	return &Client{h: h, r: bufio.NewReaderSize(handleReader{h}, pipeBufferSize)}, nil
}

// Next blocks for the next message.
func (c *Client) Next() (Message, error) {
	for {
		line, err := c.r.ReadBytes('\n')
		if err != nil {
			return Message{}, err
		}
		var m Message
		if json.Unmarshal(line, &m) == nil && (m.State != nil || m.Notice != nil) {
			return m, nil
		}
	}
}

// Close ends the connection.
func (c *Client) Close() error { return windows.CloseHandle(c.h) }

type handleReader struct{ h windows.Handle }

func (r handleReader) Read(p []byte) (int, error) {
	var n uint32
	if err := windows.ReadFile(r.h, p, &n, nil); err != nil {
		return int(n), err
	}
	return int(n), nil
}
