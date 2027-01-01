package files

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
)

// Wire layouts, shared with server-agent/internal/fileops, the WarnHack backend
// and the web app:
//
//	FILE_LIST      {path, requestId}                         → FILE_LIST_RESPONSE {requestId, entries[], error?}
//	FILE_DOWNLOAD  {path, requestId}                         → FILE_DATA × n, then an empty FILE_DATA
//	               {…, offset, length, file?}                → FILE_DATA × n, then FILE_OP_RESPONSE {requestId, part{next, size, end, file}}
//	FILE_UPLOAD    [16B requestId][8B offset][8B total][…]   → FILE_UPLOAD_ACK {requestId, bytesWritten, complete, error?}
//	               first chunk: […] = [2B pathLen][path][data]
//	FILE_OP        {op, path, requestId, newPath?, recursive?} → FILE_OP_RESPONSE {requestId, success, result?, error?}
//	FILE_DATA      [16B requestId][8B offset][8B total][chunk]
const (
	chunkSize = 64 * 1024

	// maxPart bounds one part of a download, whatever the caller asks for.
	maxPart = 8 << 20

	// maxUploadBytes bounds a single upload's declared size. It is a sanity ceiling against a
	// corrupt or hostile header, not a quota: real limits are the disk and the share's policy.
	maxUploadBytes = 100 << 30

	// maxUploadsPerChannel bounds open upload handles. A folder dropped onto the desktop uploads
	// its files one after another, so a handful is normal; hundreds means something is wrong.
	maxUploadsPerChannel = 32

	// tempPrefix marks upload temp files. Listings hide them; they are renamed into place when
	// the last byte arrives and deleted if the upload fails.
	tempPrefix = ".~wh-upload-"
)

// uploadIdleTimeout reclaims an upload whose browser went away without closing the channel, so a
// half-written temp file does not sit on the user's desktop forever. A variable so tests can
// shorten it.
var uploadIdleTimeout = 2 * time.Minute

// FS is the filesystem as seen by the signed-in Windows user.
//
// Do runs fn as that user: on Windows it impersonates the user's token on a dedicated OS thread,
// so every open, create, list, rename and delete inside fn is access-checked against the user's
// own rights and new files are owned by them. The agent's service runs as SYSTEM; doing file
// operations as SYSTEM would let any WarnHack user with file access read or overwrite anything
// on the machine, including other users' profiles and the OS itself.
//
// Roots and Resolve must be called inside Do: the user's known folders depend on their token.
// Handles opened inside Do may be read or written after Do returns — Windows checks access when
// a handle is opened, not on each read.
type FS interface {
	Do(fn func() error) error
	// Roots lists what "/" shows: the user's known folders that exist, then the drives.
	Roots() ([]Root, error)
	// Resolve maps a non-root virtual path to its native absolute path.
	Resolve(v VPath) (string, error)
	// SetHidden sets or clears the hidden attribute. Upload temp files are hidden so they do
	// not flash up on the user's desktop — and must be un-hidden after the rename, because
	// Windows keeps a file's attributes across a rename: without that step every uploaded
	// file arrived invisible.
	SetHidden(native string, hidden bool) error
}

// Root is one entry of the virtual "/" listing.
type Root struct {
	Name   string // "Desktop" or "C:"
	Native string // its native path, for stat
}

// ErrNoUser means no one is signed in to Windows, so there is no user to act as.
var ErrNoUser = errors.New("no one is signed in to Windows; sign in through the remote desktop first")

// Sender writes one encoded frame to the gateway.
type Sender func(raw []byte) error

// Handler serves file frames for every open file channel on the control connection.
type Handler struct {
	fs   FS
	send Sender
	log  *slog.Logger

	mu       sync.Mutex
	channels map[uint32]*channel

	// Activity, when set, is called after a file is uploaded to, downloaded from, or deleted on
	// this PC, so the local status tray can tell the signed-in user. who is the acting WarnHack
	// user's display name; name is the file's base name. Never called for listings or stats.
	Activity func(who, action, name string)
}

type channel struct {
	userID   string
	userName string
	ctx      context.Context
	cancel   context.CancelFunc
	uploads  map[string]*upload // by requestId
}

// upload is one in-flight upload.
//
// Lock order: an upload's mu may be held while taking Handler.mu, never the reverse. The read
// loop (chunks) and the stall timer can touch the same upload concurrently; mu and done make
// whichever comes second a no-op instead of a write to a closed file.
type upload struct {
	mu   sync.Mutex
	done bool

	file      *os.File
	tempPath  string
	finalPath string
	vpath     string
	written   int64
	total     int64
	lastWrite time.Time
}

// NewHandler builds a Handler.
func NewHandler(fs FS, send Sender, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	return &Handler{fs: fs, send: send, log: log, channels: map[uint32]*channel{}}
}

// OpenChannel registers a file channel the gateway authorized for userID. userName is the
// acting user's display name, shown by the local status tray; it may be empty.
func (h *Handler) OpenChannel(id uint32, userID, userName string) {
	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	var orphans []*upload
	if old := h.channels[id]; old != nil {
		orphans = h.detachLocked(id, old)
	}
	h.channels[id] = &channel{userID: userID, userName: userName, ctx: ctx, cancel: cancel, uploads: map[string]*upload{}}
	h.mu.Unlock()
	h.abandonAll(orphans, "channel reopened")
}

// IsOpen reports whether a channel is registered.
func (h *Handler) IsOpen(id uint32) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.channels[id] != nil
}

// CloseChannel stops the channel's downloads and abandons its unfinished uploads.
func (h *Handler) CloseChannel(id uint32) {
	h.mu.Lock()
	var orphans []*upload
	if ch := h.channels[id]; ch != nil {
		orphans = h.detachLocked(id, ch)
	}
	h.mu.Unlock()
	h.abandonAll(orphans, "channel closed")
}

// CloseAll closes every channel. Called when the control connection drops: the gateway forgets
// its channels then, so ours are dead too.
func (h *Handler) CloseAll() {
	h.mu.Lock()
	var orphans []*upload
	for id, ch := range h.channels {
		orphans = append(orphans, h.detachLocked(id, ch)...)
	}
	h.mu.Unlock()
	h.abandonAll(orphans, "connection closed")
}

// detachLocked removes a channel and returns its uploads for abandoning once h.mu is released
// (abandoning takes each upload's mu, which must not be acquired under h.mu).
func (h *Handler) detachLocked(id uint32, ch *channel) []*upload {
	ch.cancel()
	ups := make([]*upload, 0, len(ch.uploads))
	for rid, up := range ch.uploads {
		ups = append(ups, up)
		delete(ch.uploads, rid)
	}
	delete(h.channels, id)
	return ups
}

func (h *Handler) abandonAll(ups []*upload, why string) {
	for _, up := range ups {
		up.mu.Lock()
		if !up.done {
			h.abandonLocked(up, why)
		}
		up.mu.Unlock()
	}
}

// HandleFrame serves one file frame. The caller has already checked the channel is open.
func (h *Handler) HandleFrame(f *gateway.Frame) {
	h.mu.Lock()
	ch := h.channels[f.ChannelID]
	h.mu.Unlock()
	if ch == nil {
		return
	}
	switch f.Type {
	case gateway.TypeFileList:
		h.handleList(f.ChannelID, f.Payload)
	case gateway.TypeFileDownload:
		h.handleDownload(f.ChannelID, ch, f.Payload)
	case gateway.TypeFileUpload:
		h.handleUpload(f.ChannelID, ch, f.Payload)
	case gateway.TypeFileOp:
		h.handleOp(f.ChannelID, ch, f.Payload)
	}
}

// ─── FILE_LIST ──────────────────────────────────────────────

type entry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime string `json:"modTime"`
	IsDir   bool   `json:"isDir"`
}

func (h *Handler) handleList(ch uint32, payload []byte) {
	var req struct {
		Path      string `json:"path"`
		RequestID string `json:"requestId"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		h.reply(ch, gateway.TypeFileListResp, map[string]any{"requestId": "", "entries": []any{}, "error": "invalid request"})
		return
	}
	fail := func(err error) {
		h.reply(ch, gateway.TypeFileListResp, map[string]any{"requestId": req.RequestID, "entries": []any{}, "error": h.errText(err)})
	}

	v, err := Parse(req.Path)
	if err != nil {
		fail(err)
		return
	}

	var out []entry
	err = h.fs.Do(func() error {
		if v.Kind == KindRoot {
			roots, err := h.fs.Roots()
			if err != nil {
				return err
			}
			for _, r := range roots {
				e := entry{Name: r.Name, IsDir: true, Mode: "drwxrwxrwx"}
				if info, err := os.Stat(r.Native); err == nil {
					e.ModTime = info.ModTime().UTC().Format(time.RFC3339)
				}
				out = append(out, e)
			}
			return nil
		}
		native, err := h.fs.Resolve(v)
		if err != nil {
			return err
		}
		dirents, err := os.ReadDir(native)
		if err != nil {
			return err
		}
		out = make([]entry, 0, len(dirents))
		for _, d := range dirents {
			if strings.HasPrefix(d.Name(), tempPrefix) {
				continue // our own in-flight upload
			}
			info, err := d.Info()
			if err != nil {
				continue // vanished or unreadable between listing and stat
			}
			out = append(out, entry{
				Name:    d.Name(),
				Size:    info.Size(),
				Mode:    info.Mode().String(),
				ModTime: info.ModTime().UTC().Format(time.RFC3339),
				IsDir:   d.IsDir(),
			})
		}
		return nil
	})
	if err != nil {
		h.log.Debug("file list failed", "path", req.Path, "error", err.Error())
		fail(err)
		return
	}
	if out == nil {
		out = []entry{}
	}
	h.reply(ch, gateway.TypeFileListResp, map[string]any{"requestId": req.RequestID, "entries": out})
}

// ─── FILE_DOWNLOAD ──────────────────────────────────────────

func (h *Handler) handleDownload(chID uint32, ch *channel, payload []byte) {
	// With a length only one part is wanted; see downloadRequest in server-agent.
	var req struct {
		Path      string `json:"path"`
		RequestID string `json:"requestId"`
		Offset    int64  `json:"offset"`
		Length    int64  `json:"length"`
		File      string `json:"file"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		h.opError(chID, "", "invalid request")
		return
	}
	v, err := Parse(req.Path)
	if err != nil {
		h.opError(chID, req.RequestID, h.errText(err))
		return
	}
	if v.IsTop() {
		h.opError(chID, req.RequestID, "cannot download a folder")
		return
	}

	var f *os.File
	var size int64
	err = h.fs.Do(func() error {
		native, err := h.fs.Resolve(v)
		if err != nil {
			return err
		}
		info, err := os.Stat(native)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return errIsDir
		}
		size = info.Size()
		f, err = os.Open(native)
		return err
	})
	if err != nil {
		h.opError(chID, req.RequestID, h.errText(err))
		return
	}

	part := req.Length > 0
	length := min(req.Length, maxPart)
	var content io.Reader = f
	var offset int64
	if part {
		if req.File != "" && req.File != fileID(f) {
			f.Close()
			h.opError(chID, req.RequestID, "the file was replaced while it was downloaded, please try again")
			return
		}
		offset = max(req.Offset, 0)
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			f.Close()
			h.opError(chID, req.RequestID, "read failed")
			return
		}
		content = io.LimitReader(f, length)
	}

	// Streamed outside Do: the handle was opened as the user, and holding the impersonation
	// thread for the length of a large download would stall every other file operation.
	go func() {
		defer f.Close()
		buf := make([]byte, chunkSize)
		start := offset
		for {
			if ch.ctx.Err() != nil {
				return // channel closed: the browser is gone, stop reading
			}
			n, readErr := content.Read(buf)
			if n > 0 {
				if err := h.sendData(chID, req.RequestID, offset, size, buf[:n]); err != nil {
					return
				}
				offset += int64(n)
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				// Report instead of sending the end marker: an end marker after a failed read
				// makes the browser save a truncated file as if it were complete.
				h.log.Warn("download read failed", "path", req.Path, "error", readErr.Error())
				h.opError(chID, req.RequestID, "read failed")
				return
			}
		}
		if part {
			end := offset-start < length
			h.reply(chID, gateway.TypeFileOpResp, map[string]any{
				"requestId": req.RequestID, "success": true,
				"part": map[string]any{"next": offset, "size": size, "end": end, "file": fileID(f)},
			})
			if !end && offset < size {
				return
			}
		} else {
			_ = h.sendData(chID, req.RequestID, offset, size, nil)
		}
		h.log.Info("file downloaded", "path", req.Path, "bytes", offset, "userId", ch.userID)
		h.notify(ch, "download", req.Path)
	}()
}

// ─── FILE_UPLOAD ────────────────────────────────────────────

func (h *Handler) handleUpload(chID uint32, ch *channel, payload []byte) {
	if len(payload) < 32 {
		return
	}
	requestID := strings.TrimRight(string(payload[:16]), "\x00")
	offset := int64(binary.BigEndian.Uint64(payload[16:24]))
	total := int64(binary.BigEndian.Uint64(payload[24:32]))
	data := payload[32:]

	h.mu.Lock()
	up := ch.uploads[requestID]
	h.mu.Unlock()

	if up == nil {
		if offset != 0 {
			// A continuation for an upload we do not know: it failed earlier (and was already
			// reported) or the channel was reopened. Nothing useful to say twice.
			return
		}
		var err error
		up, data, err = h.startUpload(chID, ch, requestID, total, data)
		if err != nil {
			h.uploadAck(chID, requestID, 0, false, h.errText(err))
			return
		}
	}

	up.mu.Lock()
	defer up.mu.Unlock()
	if up.done {
		return // the stall timer or a channel close got there first
	}
	if offset != up.written {
		// Chunks must arrive in order. The WebSocket guarantees order end to end, so a gap or a
		// repeat means a lost or duplicated chunk — the file would be silently corrupt. Fail it
		// loudly instead.
		h.failUploadLocked(chID, ch, requestID, up, fmt.Sprintf("upload out of order: expected offset %d, got %d", up.written, offset))
		return
	}

	if int64(len(data)) > up.total-up.written {
		h.failUploadLocked(chID, ch, requestID, up, "upload is larger than its declared size")
		return
	}
	if len(data) > 0 {
		n, err := up.file.Write(data)
		up.written += int64(n)
		if err != nil {
			h.failUploadLocked(chID, ch, requestID, up, writeErrText(err))
			return
		}
	}
	up.lastWrite = time.Now()

	if up.written < up.total {
		h.uploadAck(chID, requestID, up.written, false, "")
		return
	}
	h.finishUploadLocked(chID, ch, requestID, up)
}

// startUpload validates the first chunk and creates the temp file. It returns the data bytes
// that follow the path header. The first chunk's data is written by the caller, so the offset
// check treats it uniformly with every later chunk.
func (h *Handler) startUpload(chID uint32, ch *channel, requestID string, total int64, chunk []byte) (*upload, []byte, error) {
	if requestID == "" {
		return nil, nil, errors.New("upload has no request id")
	}
	if total < 0 || total > maxUploadBytes {
		return nil, nil, errors.New("upload is too large")
	}
	if len(chunk) < 2 {
		return nil, nil, errors.New("invalid upload header")
	}
	pathLen := int(binary.BigEndian.Uint16(chunk[:2]))
	if len(chunk) < 2+pathLen {
		return nil, nil, errors.New("invalid upload header")
	}
	vpathStr := string(chunk[2 : 2+pathLen])
	data := chunk[2+pathLen:]

	h.mu.Lock()
	tooMany := len(ch.uploads) >= maxUploadsPerChannel
	h.mu.Unlock()
	if tooMany {
		return nil, nil, errors.New("too many uploads at once; wait for some to finish")
	}

	v, err := Parse(vpathStr)
	if err != nil {
		return nil, nil, err
	}
	if v.IsTop() {
		return nil, nil, fmt.Errorf("%w: cannot upload over a drive or folder root", ErrBadPath)
	}

	up := &upload{vpath: v.String(), total: total, lastWrite: time.Now()}
	err = h.fs.Do(func() error {
		final, err := h.fs.Resolve(v)
		if err != nil {
			return err
		}
		if info, err := os.Stat(final); err == nil && info.IsDir() {
			return errIsDir
		}
		dir := filepath.Dir(final)
		// Parents are created so a dropped folder arrives with its structure intact.
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		temp := filepath.Join(dir, tempPrefix+safeName(requestID)+".part")
		f, err := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		if err := h.fs.SetHidden(temp, true); err != nil {
			h.log.Debug("could not hide upload temp file", "error", err.Error())
		}
		up.file, up.tempPath, up.finalPath = f, temp, final
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	h.mu.Lock()
	ch.uploads[requestID] = up
	h.mu.Unlock()
	h.scheduleIdleCheck(chID, ch, requestID, up)
	return up, data, nil
}

// finishUploadLocked moves a complete upload into place. The caller holds up.mu.
func (h *Handler) finishUploadLocked(chID uint32, ch *channel, requestID string, up *upload) {
	up.done = true
	h.mu.Lock()
	delete(ch.uploads, requestID)
	h.mu.Unlock()

	closeErr := up.file.Close()
	up.file = nil
	if closeErr != nil {
		h.removeTemp(up)
		h.uploadAck(chID, requestID, up.written, false, writeErrText(closeErr))
		return
	}
	// Rename into place as the user: an interrupted upload never leaves a partial file under the
	// real name, and an existing file is replaced only once the new one is complete. Then clear
	// the hidden attribute the temp file carried — the rename keeps it.
	err := h.fs.Do(func() error {
		if err := os.Rename(up.tempPath, up.finalPath); err != nil {
			return err
		}
		if err := h.fs.SetHidden(up.finalPath, false); err != nil {
			h.log.Warn("uploaded file could not be un-hidden", "path", up.vpath, "error", err.Error())
		}
		return nil
	})
	if err != nil {
		h.removeTemp(up)
		h.uploadAck(chID, requestID, up.written, false, h.errText(err))
		return
	}
	h.log.Info("file uploaded", "path", up.vpath, "bytes", up.written, "userId", ch.userID)
	h.notify(ch, "upload", up.vpath)
	h.uploadAck(chID, requestID, up.written, true, "")
}

// failUploadLocked abandons an upload and tells the browser why. The caller holds up.mu.
func (h *Handler) failUploadLocked(chID uint32, ch *channel, requestID string, up *upload, msg string) {
	h.mu.Lock()
	delete(ch.uploads, requestID)
	h.mu.Unlock()
	h.abandonLocked(up, msg)
	h.uploadAck(chID, requestID, up.written, false, msg)
}

// abandonLocked closes and deletes an unfinished upload's temp file. The caller holds up.mu.
func (h *Handler) abandonLocked(up *upload, why string) {
	up.done = true
	if up.file != nil {
		_ = up.file.Close()
		up.file = nil
	}
	h.removeTemp(up)
	h.log.Info("upload abandoned", "path", up.vpath, "bytes", up.written, "of", up.total, "reason", why)
}

func (h *Handler) removeTemp(up *upload) {
	if up.tempPath == "" {
		return
	}
	temp := up.tempPath
	if err := h.fs.Do(func() error { return os.Remove(temp) }); err != nil && !errors.Is(err, os.ErrNotExist) {
		h.log.Warn("could not remove upload temp file", "error", err.Error())
	}
}

// scheduleIdleCheck abandons an upload that stops receiving chunks while its channel stays open.
func (h *Handler) scheduleIdleCheck(chID uint32, ch *channel, requestID string, up *upload) {
	var check func()
	check = func() {
		up.mu.Lock()
		defer up.mu.Unlock()
		if up.done {
			return // finished, failed, or closed
		}
		if idle := time.Since(up.lastWrite); idle < uploadIdleTimeout {
			time.AfterFunc(uploadIdleTimeout-idle, check)
			return
		}
		h.failUploadLocked(chID, ch, requestID, up, "upload stalled")
	}
	time.AfterFunc(uploadIdleTimeout, check)
}

// ─── FILE_OP ────────────────────────────────────────────────

func (h *Handler) handleOp(chID uint32, ch *channel, payload []byte) {
	var req struct {
		Op        string `json:"op"`
		Path      string `json:"path"`
		NewPath   string `json:"newPath"`
		RequestID string `json:"requestId"`
		Recursive bool   `json:"recursive"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		h.opError(chID, "", "invalid request")
		return
	}
	v, err := Parse(req.Path)
	if err != nil {
		h.opError(chID, req.RequestID, h.errText(err))
		return
	}

	protect := func() bool {
		if v.IsTop() {
			h.opError(chID, req.RequestID, "drives and the Desktop, Documents, Downloads and Home folders cannot be changed")
			return true
		}
		return false
	}

	switch req.Op {
	case "stat":
		var result map[string]any
		err := h.fs.Do(func() error {
			if v.Kind == KindRoot {
				result = map[string]any{"size": 0, "mode": "drwxrwxrwx", "modTime": "", "isDir": true}
				return nil
			}
			native, err := h.fs.Resolve(v)
			if err != nil {
				return err
			}
			info, err := os.Stat(native)
			if err != nil {
				return err
			}
			result = map[string]any{
				"size":    info.Size(),
				"mode":    info.Mode().String(),
				"modTime": info.ModTime().UTC().Format(time.RFC3339),
				"isDir":   info.IsDir(),
			}
			return nil
		})
		if err != nil {
			h.opError(chID, req.RequestID, h.errText(err))
			return
		}
		h.opOK(chID, req.RequestID, result)

	case "mkdir":
		if protect() {
			return
		}
		h.opDone(chID, ch, req.RequestID, req.Op, v.String(), h.fs.Do(func() error {
			native, err := h.fs.Resolve(v)
			if err != nil {
				return err
			}
			return os.MkdirAll(native, 0o755)
		}))

	case "rm":
		if protect() {
			return
		}
		h.opDone(chID, ch, req.RequestID, req.Op, v.String(), h.fs.Do(func() error {
			native, err := h.fs.Resolve(v)
			if err != nil {
				return err
			}
			if req.Recursive {
				// RemoveAll returns nil for a missing path; report it as missing instead, so a
				// user deleting something already gone is told so rather than shown "done".
				if _, err := os.Lstat(native); err != nil {
					return err
				}
				return os.RemoveAll(native)
			}
			return os.Remove(native)
		}))

	case "rename":
		if protect() {
			return
		}
		nv, err := Parse(req.NewPath)
		if err != nil {
			h.opError(chID, req.RequestID, h.errText(err))
			return
		}
		if nv.IsTop() {
			h.opError(chID, req.RequestID, "cannot rename over a drive or folder root")
			return
		}
		if !v.SameTop(nv) {
			h.opError(chID, req.RequestID, "can only rename within the same drive or folder")
			return
		}
		h.opDone(chID, ch, req.RequestID, req.Op, v.String()+" -> "+nv.String(), h.fs.Do(func() error {
			from, err := h.fs.Resolve(v)
			if err != nil {
				return err
			}
			to, err := h.fs.Resolve(nv)
			if err != nil {
				return err
			}
			return os.Rename(from, to)
		}))

	case "chmod":
		h.opError(chID, req.RequestID, "permissions (chmod) are not supported on Windows")

	default:
		h.opError(chID, req.RequestID, fmt.Sprintf("unknown op: %s", req.Op))
	}
}

func (h *Handler) opDone(chID uint32, ch *channel, requestID, op, what string, err error) {
	if err != nil {
		h.opError(chID, requestID, h.errText(err))
		return
	}
	h.log.Info("file operation", "op", op, "path", what, "userId", ch.userID)
	if op == "rm" {
		h.notify(ch, "delete", what)
	}
	h.opOK(chID, requestID, nil)
}

// notify reports a file action to the status tray, if one is listening. The name is the base of
// the virtual path (which always uses '/'), so a Windows profile layout is never disclosed.
func (h *Handler) notify(ch *channel, action, vpath string) {
	if h.Activity == nil {
		return
	}
	name := vpath
	if i := strings.LastIndexByte(vpath, '/'); i >= 0 {
		name = vpath[i+1:]
	}
	if name == "" {
		name = vpath
	}
	h.Activity(ch.userName, action, name)
}

// ─── Replies ────────────────────────────────────────────────

var errIsDir = errors.New("is a folder")

// errText turns an error into a message for the browser. It never includes a native path: a
// Windows error message often embeds the full path, which can disclose the profile layout.
func (h *Handler) errText(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrBadPath), errors.Is(err, ErrNoUser):
		return err.Error()
	case errors.Is(err, errIsDir):
		return "that is a folder"
	case errors.Is(err, os.ErrNotExist):
		return "path not found"
	case errors.Is(err, os.ErrPermission):
		return "access denied"
	case errors.Is(err, os.ErrExist):
		return "already exists"
	default:
		h.log.Debug("file operation failed", "error", err.Error())
		return "operation failed"
	}
}

func writeErrText(err error) string {
	if errors.Is(err, os.ErrPermission) {
		return "access denied"
	}
	// Disk-full is the realistic write failure; say so rather than "operation failed".
	if strings.Contains(strings.ToLower(err.Error()), "not enough space") ||
		strings.Contains(strings.ToLower(err.Error()), "no space") {
		return "the disk is full"
	}
	return "write failed"
}

func (h *Handler) reply(chID uint32, t byte, body any) {
	payload, err := json.Marshal(body)
	if err != nil {
		return
	}
	h.sendFrame(chID, t, payload)
}

func (h *Handler) opOK(chID uint32, requestID string, result any) {
	body := map[string]any{"requestId": requestID, "success": true}
	if result != nil {
		body["result"] = result
	}
	h.reply(chID, gateway.TypeFileOpResp, body)
}

func (h *Handler) opError(chID uint32, requestID, msg string) {
	h.reply(chID, gateway.TypeFileOpResp, map[string]any{"requestId": requestID, "success": false, "error": msg})
}

func (h *Handler) uploadAck(chID uint32, requestID string, written int64, complete bool, errMsg string) {
	body := map[string]any{"requestId": requestID, "bytesWritten": written, "complete": complete}
	if errMsg != "" {
		body["error"] = errMsg
	}
	h.reply(chID, gateway.TypeFileUploadAck, body)
}

func (h *Handler) sendData(chID uint32, requestID string, offset, total int64, chunk []byte) error {
	p := make([]byte, 32+len(chunk))
	copy(p[:16], requestID)
	binary.BigEndian.PutUint64(p[16:24], uint64(offset))
	binary.BigEndian.PutUint64(p[24:32], uint64(total))
	copy(p[32:], chunk)
	return h.sendFrame(chID, gateway.TypeFileData, p)
}

func (h *Handler) sendFrame(chID uint32, t byte, payload []byte) error {
	raw, err := gateway.Encode(&gateway.Frame{Type: t, ChannelID: chID, Payload: payload})
	if err != nil {
		return err
	}
	return h.send(raw)
}

// safeName keeps only characters valid in a Windows file name, for the temp-file suffix.
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}
