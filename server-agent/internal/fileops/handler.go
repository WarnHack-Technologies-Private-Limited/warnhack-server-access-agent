// Package fileops handles file transfer operations on the server agent: list,
// download, upload, mkdir, rm, rename, chmod, stat.
//
// They have the file rights of the user terminals run as (RUN_AS_USER), so
// root's unless that is set, and reach the folders in FILE_ALLOWED_DIRS, so
// everything unless that is set. The agent does not know the rights of single
// WarnHack users; the gateway checks those.
package fileops

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const chunkSize = 65536 // 64KB

var (
	// errPathDenied means the path is outside the configured allowlist.
	errPathDenied = errors.New("access denied")
	// errPathUnresolvable means neither the path nor its parent could be resolved.
	errPathUnresolvable = errors.New("path not found")
)

// fileEntry is one row of a FILE_LIST_RESPONSE.
type fileEntry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime string `json:"modTime"`
	IsDir   bool   `json:"isDir"`
	Owner   string `json:"owner,omitempty"`
	Group   string `json:"group,omitempty"`
}

// SendFunc sends a raw binary frame back to the gateway.
type SendFunc func(channelID uint32, data []byte) error

// Handler processes file transfer frames.
type Handler struct {
	send    SendFunc
	runAs   *account // nil: as the agent itself
	uploads sync.Map // requestId → *uploadState

	mu        sync.Mutex
	downloads map[*download]struct{}

	workersMu sync.Mutex
	workers   map[uint32]*worker // channelID → its queue, see dispatch.go
}

// maxPart bounds one part of a download, whatever the caller asks for.
const maxPart = 8 << 20

// downloadRequest asks for a file. Without a length that is all of it, as fast
// as the connection takes it. With one it is a single part, answered with a
// downloadPart after its data, so that the caller sets the pace, terminals on
// the same connection are never far behind it, and a download can go on after
// the connection was lost.
type downloadRequest struct {
	Path      string `json:"path"`
	RequestID string `json:"requestId"`
	Offset    int64  `json:"offset"`
	Length    int64  `json:"length"`
	// File is what the part before said it was, to notice a replaced file.
	File string `json:"file"`
}

type downloadPart struct {
	Next int64  `json:"next"` // where the next part begins
	Size int64  `json:"size"`
	End  bool   `json:"end"` // nothing follows
	File string `json:"file"`
}

// fileID tells a file from another one that took its name.
func fileID(f *os.File) string {
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%x-%x", st.Dev, st.Ino)
}

type download struct {
	channelID uint32
	cancelled atomic.Bool
}

// uploadState is an upload being spooled next to its target. The target is only
// touched once every byte has arrived, so a dropped connection leaves it intact.
type uploadState struct {
	channelID uint32
	file      *os.File
	spool     place
	target    place // shares its folder handle with spool
	written   int64
	total     int64
}

// discard drops an unfinished upload.
func (u *uploadState) discard() {
	defer u.target.close()
	u.file.Close()
	_ = u.spool.remove()
}

// commit puts the finished upload in place.
//
// A new file is renamed into place. An existing one is rewritten through its
// own inode: that keeps its owner, mode and hard links, and a file bind-mounted
// into a container would otherwise keep showing the container the old content.
func (u *uploadState) commit() error {
	defer u.target.close()
	if err := u.file.Close(); err != nil {
		_ = u.spool.remove()
		return err
	}
	if _, err := u.target.stat(); errors.Is(err, fs.ErrNotExist) {
		if err := u.spool.rename(u.target); err != nil {
			_ = u.spool.remove()
			return err
		}
		return nil
	}
	in, err := u.spool.open(os.O_RDONLY, 0)
	if err != nil {
		_ = u.spool.remove()
		return err
	}
	defer in.Close()
	out, err := u.target.open(os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		_ = u.spool.remove()
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		// The target is damaged now; keep the only complete copy.
		return fmt.Errorf("%w (the complete upload is kept at %s)", err, u.spool.path())
	}
	_ = u.spool.remove()
	return nil
}

// NewHandler creates a file operations handler.
func NewHandler(send SendFunc) *Handler {
	return &Handler{send: send, downloads: make(map[*download]struct{}), workers: make(map[uint32]*worker)}
}

// RunAs gives file operations the rights of a system user from now on. Empty and
// "root" leave them with the agent's own.
func (h *Handler) RunAs(user string) *Handler {
	h.runAs = nil
	if user != "" && user != "root" {
		h.runAs = &account{name: user}
	}
	return h
}

// as calls fn with the rights file operations have. If the user cannot be
// taken on, fn is not called.
func (h *Handler) as(fn func()) error {
	if h.runAs == nil {
		fn()
		return nil
	}
	id, err := h.runAs.identity()
	if err == nil {
		err = id.run(fn)
	}
	if err != nil {
		slog.Error("File operation refused: cannot act as RUN_AS_USER", "user", h.runAs.name, "error", err)
	}
	return err
}

// locate finds the place for a path from a request.
func (h *Handler) locate(p string) (place, error) {
	if h.runAs != nil && p != "" && !filepath.IsAbs(p) {
		if id, err := h.runAs.identity(); err == nil {
			p = filepath.Join(id.home, p)
		}
	}
	return locate(p)
}

const noIdentity = "the user set in RUN_AS_USER is not available on this server"

// Busy reports whether a file is being transferred.
func (h *Handler) Busy() bool {
	busy := false
	h.uploads.Range(func(_, _ interface{}) bool { busy = true; return false })
	h.mu.Lock()
	defer h.mu.Unlock()
	return busy || len(h.downloads) > 0
}

// HandleFileList processes a FILE_LIST request.
func (h *Handler) HandleFileList(channelID uint32, payload []byte) {
	var req struct {
		Path      string `json:"path"`
		RequestID string `json:"requestId"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		h.sendJSON(channelID, 0x11, map[string]interface{}{
			"requestId": "", "entries": []interface{}{}, "error": "invalid request",
		})
		return
	}

	// The file manager opens at "/". When an allowlist is configured, "/" is
	// inside none of the roots, so return a virtual listing of the permitted
	// roots rather than failing the very first request of every session.
	if isRootRequest(req.Path) && len(allowedBaseDirs) > 0 {
		h.sendJSON(channelID, 0x11, map[string]interface{}{
			"requestId": req.RequestID, "entries": virtualRootEntries(),
		})
		return
	}

	if h.as(func() { h.list(channelID, req.RequestID, req.Path) }) != nil {
		h.sendListError(channelID, req.RequestID, noIdentity)
	}
}

func (h *Handler) sendListError(channelID uint32, requestID, msg string) {
	h.sendJSON(channelID, 0x11, map[string]interface{}{
		"requestId": requestID, "entries": []interface{}{}, "error": msg,
	})
}

func (h *Handler) list(channelID uint32, requestID, path string) {
	dir, err := h.locate(path)
	if err != nil {
		h.sendListError(channelID, requestID, pathErrMsg(err))
		return
	}
	defer dir.close()
	entries, err := dir.readDir()
	if err != nil {
		h.sendListError(channelID, requestID, sanitizeErr(err))
		return
	}

	result := make([]fileEntry, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		fe := fileEntry{
			Name:    e.Name(),
			Size:    info.Size(),
			Mode:    info.Mode().String(),
			ModTime: info.ModTime().UTC().Format(time.RFC3339),
			IsDir:   e.IsDir(),
		}
		// Try to get owner/group (Linux)
		if stat, ok := info.Sys().(*fileStatUID); ok {
			fe.Owner = strconv.Itoa(int(stat.UID))
			fe.Group = strconv.Itoa(int(stat.GID))
		}
		result = append(result, fe)
	}

	h.sendJSON(channelID, 0x11, map[string]interface{}{
		"requestId": requestID, "entries": result,
	})
}

// HandleFileDownload processes a FILE_DOWNLOAD request.
func (h *Handler) HandleFileDownload(channelID uint32, payload []byte) {
	var req downloadRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		h.sendError(channelID, "", "invalid request")
		return
	}

	if h.as(func() { h.download(channelID, req) }) != nil {
		h.sendError(channelID, req.RequestID, noIdentity)
	}
}

func (h *Handler) download(channelID uint32, req downloadRequest) {
	requestID := req.RequestID
	source, err := h.locate(req.Path)
	if err != nil {
		h.sendError(channelID, requestID, pathErrMsg(err))
		return
	}
	defer source.close()
	info, err := source.stat()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			h.sendError(channelID, requestID, "path not found")
		} else {
			h.sendError(channelID, requestID, sanitizeErr(err))
		}
		return
	}
	if info.IsDir() {
		h.sendError(channelID, requestID, "cannot download a directory")
		return
	}
	if !info.Mode().IsRegular() {
		// Opening a named pipe blocks until something writes to it, and
		// /dev/zero never ends.
		h.sendError(channelID, requestID, "not a regular file")
		return
	}

	f, err := source.open(os.O_RDONLY, 0)
	if err != nil {
		h.sendError(channelID, requestID, sanitizeErr(err))
		return
	}

	filePath := source.path()
	totalSize := info.Size()

	// What the caller gets of the file: all of it, or one part.
	part := req.Length > 0
	var content io.Reader = f
	var offset int64
	if part {
		if req.File != "" && req.File != fileID(f) {
			f.Close()
			h.sendError(channelID, requestID, "the file was replaced while it was downloaded, please try again")
			return
		}
		if _, err := f.Seek(max(req.Offset, 0), io.SeekStart); err != nil {
			f.Close()
			h.sendError(channelID, requestID, sanitizeErr(err))
			return
		}
		offset = max(req.Offset, 0)
		content = io.LimitReader(f, min(req.Length, maxPart))
	}

	d := &download{channelID: channelID}
	h.mu.Lock()
	h.downloads[d] = struct{}{}
	h.mu.Unlock()

	// Stream file in chunks in a goroutine
	go func() {
		defer func() {
			f.Close()
			h.mu.Lock()
			delete(h.downloads, d)
			h.mu.Unlock()
		}()
		buf := make([]byte, chunkSize)
		start := offset

		for {
			n, readErr := content.Read(buf)
			// Stop when nobody is reading any more: a caller that only wanted
			// the start of a large file closes the channel.
			if d.cancelled.Load() {
				return
			}
			if n > 0 {
				if err := h.sendFileData(channelID, requestID, offset, totalSize, buf[:n]); err != nil {
					slog.Warn("File download stopped", "path", filePath, "bytes", offset, "error", err)
					return
				}
				offset += int64(n)
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				h.sendError(channelID, requestID, "read failed")
				return
			}
		}
		if part {
			h.sendJSON(channelID, 0x17, map[string]interface{}{
				"requestId": requestID, "success": true,
				"part": downloadPart{Next: offset, Size: totalSize, End: offset-start < min(req.Length, maxPart), File: fileID(f)},
			})
			return
		}
		if now, err := f.Stat(); err == nil && offset < totalSize && now.Size() < totalSize {
			h.sendError(channelID, requestID, "the file became shorter while it was read, please try again")
			return
		}
		// Send final empty chunk to signal completion
		_ = h.sendFileData(channelID, requestID, offset, totalSize, nil)
		slog.Info("File download complete", "path", filePath, "bytes", offset)
	}()
}

// HandleFileUpload processes a FILE_UPLOAD chunk.
func (h *Handler) HandleFileUpload(channelID uint32, payload []byte) {
	if len(payload) < 32 {
		return
	}
	if h.as(func() { h.upload(channelID, payload) }) != nil {
		h.sendUploadAck(channelID, trimRequestID(payload[:16]), 0, true, noIdentity)
	}
}

func (h *Handler) upload(channelID uint32, payload []byte) {
	requestID := trimRequestID(payload[:16])
	offset := int64(binary.BigEndian.Uint64(payload[16:24]))
	totalSize := int64(binary.BigEndian.Uint64(payload[24:32]))
	chunk := payload[32:]

	val, loaded := h.uploads.Load(requestID)
	var state *uploadState

	if !loaded {
		// First chunk — extract path
		if offset != 0 || len(chunk) < 2 {
			return
		}
		pathLen := int(binary.BigEndian.Uint16(chunk[:2]))
		if len(chunk) < 2+pathLen {
			return
		}
		target, pathErr := h.locate(string(chunk[2 : 2+pathLen]))
		if pathErr != nil {
			h.sendUploadAck(channelID, requestID, 0, true, pathErrMsg(pathErr))
			return
		}
		fileData := chunk[2+pathLen:]

		// Ensure parent directory exists
		if err := target.mkdirParent(0755); err != nil {
			target.close()
			h.sendUploadAck(channelID, requestID, 0, true, sanitizeErr(err))
			return
		}

		if info, err := target.stat(); err == nil && !info.Mode().IsRegular() {
			target.close()
			h.sendUploadAck(channelID, requestID, 0, true, "target is not a regular file")
			return
		}
		f, spool, err := createSpool(target)
		if err != nil {
			slog.Warn("Upload failed", "path", target.path(), "error", err)
			target.close()
			h.sendUploadAck(channelID, requestID, 0, true, sanitizeErr(err))
			return
		}

		state = &uploadState{channelID: channelID, file: f, spool: spool, target: target, total: totalSize}
		h.uploads.Store(requestID, state)
		chunk = fileData
		// An empty first chunk is only the end of the upload for an empty file.
		if len(chunk) == 0 && totalSize > 0 {
			h.sendUploadAck(channelID, requestID, 0, false, "")
			return
		}
	} else {
		state = val.(*uploadState)
		if offset != state.written {
			// A part is missing; going on would put the rest in the wrong place.
			state.discard()
			h.uploads.Delete(requestID)
			h.sendUploadAck(channelID, requestID, state.written, true, "upload interrupted, please try again")
			return
		}
	}

	n, err := state.file.Write(chunk)
	state.written += int64(n)
	if err != nil {
		slog.Error("Upload failed", "path", state.target.path(), "bytes", state.written, "error", err)
		state.discard()
		h.uploads.Delete(requestID)
		h.sendUploadAck(channelID, requestID, state.written, true, "write failed: "+rootCause(err))
		return
	}

	if state.written < state.total && len(chunk) > 0 {
		h.sendUploadAck(channelID, requestID, state.written, false, "")
		return
	}

	// Off the caller's read loop: rewriting a large file takes long enough to
	// stall every other session on the connection.
	h.uploads.Delete(requestID)
	go func() {
		errMsg := noIdentity
		_ = h.as(func() {
			errMsg = ""
			if err := state.commit(); err != nil {
				slog.Error("Upload failed", "path", state.target.path(), "error", err)
				errMsg = "write failed: " + rootCause(err)
			} else {
				slog.Info("File upload complete", "path", state.target.path(), "bytes", state.written)
			}
		})
		h.sendUploadAck(channelID, requestID, state.written, true, errMsg)
	}()
}

// createSpool opens the temporary file an upload is collected in, in the target's
// own directory so it can be renamed into place.
func createSpool(target place) (*os.File, place, error) {
	for i := 0; ; i++ {
		spool := target.sibling(fmt.Sprintf(".warnhack-upload-%d-%d", time.Now().UnixNano(), i))
		// Mode 0666 less the umask, as for any newly created file.
		f, err := spool.open(os.O_RDWR|os.O_CREATE|os.O_EXCL, 0666)
		if errors.Is(err, fs.ErrExist) && i < 100 {
			continue
		}
		return f, spool, err
	}
}

// rootCause names the system error ("no space left on device") without the
// spool path around it, except when commit says where a copy was kept.
func rootCause(err error) string {
	if strings.Contains(err.Error(), "is kept at") {
		return err.Error()
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return "operation failed"
}

type opRequest struct {
	Op        string `json:"op"`
	Path      string `json:"path"`
	RequestID string `json:"requestId"`
	NewPath   string `json:"newPath,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

// HandleFileOp processes a FILE_OP request (mkdir, rm, rename, chmod, stat).
func (h *Handler) HandleFileOp(channelID uint32, payload []byte) {
	var req opRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		h.sendOpResp(channelID, "", false, nil, "invalid request")
		return
	}

	if h.as(func() { h.op(channelID, req) }) != nil {
		h.sendOpResp(channelID, req.RequestID, false, nil, noIdentity)
	}
}

func (h *Handler) op(channelID uint32, req opRequest) {
	p, err := h.locate(req.Path)
	if err != nil {
		h.sendOpResp(channelID, req.RequestID, false, nil, pathErrMsg(err))
		return
	}

	defer p.close()

	switch req.Op {
	case "mkdir":
		err := p.mkdirAll(0755)
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, sanitizeErr(err))

	case "rm":
		var err error
		if req.Recursive {
			err = p.removeAll()
		} else {
			err = p.remove()
		}
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, sanitizeErr(err))

	case "rename":
		newPath, err := h.locate(req.NewPath)
		if err != nil {
			h.sendOpResp(channelID, req.RequestID, false, nil, pathErrMsg(err))
			return
		}
		defer newPath.close()
		err = p.rename(newPath)
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, sanitizeErr(err))

	case "chmod":
		mode, err := strconv.ParseUint(req.Mode, 8, 32)
		if err != nil {
			h.sendOpResp(channelID, req.RequestID, false, nil, "invalid mode")
			return
		}
		err = p.chmod(fs.FileMode(mode))
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, sanitizeErr(err))

	case "stat":
		info, err := p.stat()
		if err != nil {
			h.sendOpResp(channelID, req.RequestID, false, nil, sanitizeErr(err))
			return
		}
		h.sendOpResp(channelID, req.RequestID, true, map[string]interface{}{
			"size":    info.Size(),
			"mode":    info.Mode().String(),
			"modTime": info.ModTime().UTC().Format(time.RFC3339),
			"isDir":   info.IsDir(),
		}, "")

	default:
		h.sendOpResp(channelID, req.RequestID, false, nil, fmt.Sprintf("unknown op: %s", req.Op))
	}
}

// ─── Helpers ─────────────────────────────────────────────────

func (h *Handler) sendJSON(channelID uint32, frameType byte, data interface{}) {
	payload, err := json.Marshal(data)
	if err != nil {
		return
	}
	_ = h.sendFrame(channelID, frameType, payload)
}

func (h *Handler) sendFrame(channelID uint32, frameType byte, payload []byte) error {
	buf := make([]byte, 9+len(payload))
	buf[0] = frameType
	binary.BigEndian.PutUint32(buf[1:5], channelID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[9:], payload)
	return h.send(channelID, buf)
}

func (h *Handler) sendFileData(channelID uint32, requestID string, offset, totalSize int64, chunk []byte) error {
	// [16B requestId][8B offset BE][8B totalSize BE][chunk]
	header := make([]byte, 32+len(chunk))
	copy(header[:16], padRequestID(requestID))
	binary.BigEndian.PutUint64(header[16:24], uint64(offset))
	binary.BigEndian.PutUint64(header[24:32], uint64(totalSize))
	if len(chunk) > 0 {
		copy(header[32:], chunk)
	}
	return h.sendFrame(channelID, 0x13, header)
}

func (h *Handler) sendUploadAck(channelID uint32, requestID string, written int64, complete bool, errMsg string) {
	resp := map[string]interface{}{
		"requestId":    requestID,
		"bytesWritten": written,
		"complete":     complete,
	}
	if errMsg != "" {
		resp["error"] = errMsg
	}
	h.sendJSON(channelID, 0x15, resp)
}

func (h *Handler) sendError(channelID uint32, requestID, msg string) {
	h.sendJSON(channelID, 0x17, map[string]interface{}{
		"requestId": requestID, "success": false, "error": msg,
	})
}

func (h *Handler) sendOpResp(channelID uint32, requestID string, success bool, result interface{}, errMsg string) {
	resp := map[string]interface{}{
		"requestId": requestID,
		"success":   success,
	}
	if result != nil {
		resp["result"] = result
	}
	if errMsg != "" {
		resp["error"] = errMsg
	}
	h.sendJSON(channelID, 0x17, resp)
}

// allowedBaseDirs optionally restricts file operations to a set of roots.
//
// EMPTY BY DEFAULT — the filesystem is unrestricted, matching SSH/SFTP mode.
// Rationale: without RUN_AS_USER the agent opens a root login shell for any user
// the gateway authorizes, and SSH sessions already get unrestricted SFTP
// access. A hardcoded allowlist therefore blocked nothing an authorized user
// could not already reach through the shell, while breaking the file manager
// outright (it opens at "/", which is inside none of the roots) and denying
// every real data path outside the list (/mnt, /data, /var/lib, extra mounts).
//
// Operators who do want containment can opt in:
//
//	FILE_ALLOWED_DIRS=/home:/srv
//
// When a list IS configured, "/" is served as a virtual listing of the
// permitted roots so the file manager still has a usable landing page.
var allowedBaseDirs []string

func init() {
	if env := os.Getenv("FILE_ALLOWED_DIRS"); env != "" {
		allowedBaseDirs = splitDirs(env)
	}
}

// SetAllowedBaseDirs overrides the allowed base directories.
// An empty or nil slice disables path restriction.
func SetAllowedBaseDirs(dirs []string) {
	allowedBaseDirs = splitDirs(strings.Join(dirs, ":"))
}

// splitDirs parses a colon-separated directory list, dropping empty entries and
// normalising trailing slashes so prefix comparisons behave predictably.
func splitDirs(env string) []string {
	parts := strings.Split(env, ":")
	dirs := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p != "/" {
			p = strings.TrimRight(p, "/")
		}
		dirs = append(dirs, p)
	}
	return dirs
}

func sanitizePath(p string) (string, error) {
	if p == "" {
		p = "/"
	}
	cleaned := filepath.Clean(p)
	if !filepath.IsAbs(cleaned) {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "/"
		}
		cleaned = filepath.Join(home, cleaned)
	}
	// Resolve symlinks so a configured allowlist cannot be bypassed by pointing
	// a link at a directory outside the permitted roots.
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		// If path doesn't exist yet (e.g., mkdir, upload target), resolve parent
		parent := filepath.Dir(cleaned)
		resolvedParent, err2 := filepath.EvalSymlinks(parent)
		if err2 != nil {
			return "", fmt.Errorf("%w: %s", errPathUnresolvable, cleaned)
		}
		resolved = filepath.Join(resolvedParent, filepath.Base(cleaned))
	}
	if !pathAllowed(resolved) {
		return "", fmt.Errorf("%w: path outside allowed directories", errPathDenied)
	}
	return resolved, nil
}

// pathAllowed reports whether resolved falls inside the configured roots.
// With no roots configured every path is permitted (SSH/SFTP parity).
func pathAllowed(resolved string) bool {
	base, restricted := allowedBase(resolved)
	return !restricted || base != ""
}

// allowedBase returns the configured root resolved falls in, or "" if none, and
// whether any roots are configured.
func allowedBase(resolved string) (base string, restricted bool) {
	for _, base := range allowedBaseDirs {
		if base == "/" || resolved == base || strings.HasPrefix(resolved, base+"/") {
			return base, true
		}
	}
	return "", len(allowedBaseDirs) > 0
}

// isRootRequest reports whether the requested path refers to the filesystem
// root, which is what the file manager asks for on open.
func isRootRequest(p string) bool {
	return p == "" || filepath.Clean(p) == "/"
}

// virtualRootEntries lists the configured roots as navigable directories.
// Entry names are absolute paths; the file manager detects the leading "/" and
// navigates to them directly instead of appending to the current path.
func virtualRootEntries() []fileEntry {
	entries := make([]fileEntry, 0, len(allowedBaseDirs))
	for _, base := range allowedBaseDirs {
		fe := fileEntry{Name: base, IsDir: true, Mode: "drwxr-xr-x"}
		if root, err := openBase(base); err == nil {
			if info, err := root.Stat("."); err == nil {
				fe.Mode = info.Mode().String()
				fe.ModTime = info.ModTime().UTC().Format(time.RFC3339)
			}
			root.Close()
		}
		entries = append(entries, fe)
	}
	return entries
}

// pathErrMsg maps a sanitizePath failure to a client-facing reason. Policy
// rejections and unresolvable paths used to be reported identically as
// "access denied", which made a real misconfiguration indistinguishable from a
// bad path.
func pathErrMsg(err error) string {
	if errors.Is(err, errPathDenied) {
		return "access denied"
	}
	return "path not found"
}

func trimRequestID(raw []byte) string { return strings.TrimRight(string(raw), "\x00") }

func requestIDOf(payload []byte) string {
	var req struct {
		RequestID string `json:"requestId"`
	}
	_ = json.Unmarshal(payload, &req)
	return req.RequestID
}

func padRequestID(id string) []byte {
	buf := make([]byte, 16)
	copy(buf, []byte(id))
	return buf
}

func sanitizeErr(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, fs.ErrPermission):
		return "access denied"
	}
	return "operation failed"
}

// fileStatUID extracts UID/GID from syscall stat (Linux only).
// This is a placeholder — the actual implementation uses syscall.Stat_t.
type fileStatUID struct {
	UID uint32
	GID uint32
}

// getOwnership tries to get UID/GID from file info.
func getOwnership(info os.FileInfo) (uid, gid string) {
	// Platform-specific — see fileops_linux.go
	return "", ""
}

// LookupUsername resolves a UID to a username.
func LookupUsername(uid string) string {
	u, err := user.LookupId(uid)
	if err != nil {
		return uid
	}
	return u.Username
}
