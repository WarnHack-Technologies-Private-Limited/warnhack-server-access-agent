// Package sshfile handles file transfer operations over an SSH connection
// using SFTP. Used by the local agent when in SSH-only mode (no server agent).
package ssh

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

const (
	chunkSize       = 65536 // 64KB
	frameHeaderSize = 9
)

// FileHandler manages SFTP file operations over an SSH connection.
type FileHandler struct {
	ssh     *gossh.Client
	sftp    *sftp.Client
	conn    *websocket.Conn
	mu      *sync.Mutex // shared write mutex for WebSocket (prevents concurrent writes)
	uploads sync.Map    // requestId → *uploadState
}

// uploadState is an upload being collected next to its target, which is only
// touched once every byte has arrived.
type uploadState struct {
	file    *sftp.File
	spool   string
	target  string
	written int64
	total   int64
}

// NewFileHandler creates an SFTP file handler from an existing SSH client.
func NewFileHandler(sshClient *gossh.Client, wsConn *websocket.Conn) (*FileHandler, error) {
	sc, err := sftp.NewClient(sshClient)
	if err != nil {
		return nil, fmt.Errorf("sftp client: %w", err)
	}
	return &FileHandler{ssh: sshClient, sftp: sc, conn: wsConn, mu: &sync.Mutex{}}, nil
}

// NewFileHandlerWithMutex creates an SFTP file handler that uses an external mutex
// for WebSocket writes. This prevents concurrent writes when SSH output and file
// responses share the same WebSocket connection.
func NewFileHandlerWithMutex(sshClient *gossh.Client, wsConn *websocket.Conn, mu *sync.Mutex) (*FileHandler, error) {
	sc, err := sftp.NewClient(sshClient)
	if err != nil {
		return nil, fmt.Errorf("sftp client: %w", err)
	}
	return &FileHandler{ssh: sshClient, sftp: sc, conn: wsConn, mu: mu}, nil
}

// Close cleans up the SFTP session and drops unfinished uploads.
func (h *FileHandler) Close() {
	// Closing the client ends a request the server does not answer.
	overdue := time.AfterFunc(2*time.Second, func() { h.sftp.Close() })
	defer overdue.Stop()
	h.uploads.Range(func(key, value interface{}) bool {
		h.uploads.Delete(key)
		h.discard(value.(*uploadState))
		return true
	})
	h.sftp.Close()
}

func (h *FileHandler) discard(u *uploadState) {
	u.file.Close()
	_ = h.sftp.Remove(u.spool)
}

// HandleFrame processes a file transfer frame from the browser.
func (h *FileHandler) HandleFrame(data []byte) {
	if len(data) < frameHeaderSize {
		return
	}
	frameType := data[0]
	channelID := binary.BigEndian.Uint32(data[1:5])
	payloadLen := uint64(binary.BigEndian.Uint32(data[5:9]))
	if payloadLen > uint64(len(data)-frameHeaderSize) {
		slog.Warn("Dropping a cut-off file frame", "declared", payloadLen, "got", len(data)-frameHeaderSize)
		return
	}
	payload := data[frameHeaderSize : frameHeaderSize+payloadLen]

	switch frameType {
	case 0x10: // FILE_LIST
		h.handleList(channelID, payload)
	case 0x12: // FILE_DOWNLOAD
		h.handleDownload(channelID, payload)
	case 0x14: // FILE_UPLOAD
		h.handleUpload(channelID, payload)
	case 0x16: // FILE_OP
		h.handleOp(channelID, payload)
	}
}

func (h *FileHandler) handleList(channelID uint32, payload []byte) {
	var req struct {
		Path      string `json:"path"`
		RequestID string `json:"requestId"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		h.sendJSON(channelID, 0x11, map[string]interface{}{
			"requestId": "", "entries": []interface{}{}, "error": err.Error(),
		})
		return
	}

	dirPath := sanitize(req.Path)
	entries, err := h.sftp.ReadDir(dirPath)
	if err != nil {
		h.sendJSON(channelID, 0x11, map[string]interface{}{
			"requestId": req.RequestID, "entries": []interface{}{}, "error": err.Error(),
		})
		return
	}

	type fe struct {
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		Mode    string `json:"mode"`
		ModTime string `json:"modTime"`
		IsDir   bool   `json:"isDir"`
	}
	result := make([]fe, 0, len(entries))
	for _, e := range entries {
		result = append(result, fe{
			Name:    e.Name(),
			Size:    e.Size(),
			Mode:    e.Mode().String(),
			ModTime: e.ModTime().UTC().Format(time.RFC3339),
			IsDir:   e.IsDir(),
		})
	}

	h.sendJSON(channelID, 0x11, map[string]interface{}{
		"requestId": req.RequestID, "entries": result,
	})
}

func (h *FileHandler) handleDownload(channelID uint32, payload []byte) {
	var req struct {
		Path      string `json:"path"`
		RequestID string `json:"requestId"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		h.sendError(channelID, "", err.Error())
		return
	}

	filePath := sanitize(req.Path)
	info, err := h.sftp.Stat(filePath)
	if err != nil {
		h.sendError(channelID, req.RequestID, err.Error())
		return
	}

	f, err := h.sftp.Open(filePath)
	if err != nil {
		h.sendError(channelID, req.RequestID, err.Error())
		return
	}

	if !info.Mode().IsRegular() {
		f.Close()
		h.sendError(channelID, req.RequestID, "not a regular file")
		return
	}

	totalSize := info.Size()
	go func() {
		defer f.Close()
		buf := make([]byte, chunkSize)
		var offset int64
		for {
			n, readErr := f.Read(buf)
			if n > 0 {
				if h.sendFileData(channelID, req.RequestID, offset, totalSize, buf[:n]) != nil {
					return // nobody is reading any more
				}
				offset += int64(n)
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				h.sendError(channelID, req.RequestID, "read failed: "+readErr.Error())
				return
			}
		}
		if now, err := f.Stat(); err == nil && offset < totalSize && now.Size() < totalSize {
			h.sendError(channelID, req.RequestID, "the file became shorter while it was read, please try again")
			return
		}
		_ = h.sendFileData(channelID, req.RequestID, offset, totalSize, nil)
		slog.Info("SFTP download complete", "path", filePath, "bytes", offset)
	}()
}

func (h *FileHandler) handleUpload(channelID uint32, payload []byte) {
	if len(payload) < 32 {
		return
	}
	requestID := strings.TrimRight(string(payload[:16]), "\x00")
	offset := int64(binary.BigEndian.Uint64(payload[16:24]))
	totalSize := int64(binary.BigEndian.Uint64(payload[24:32]))
	chunk := payload[32:]

	val, loaded := h.uploads.Load(requestID)
	var state *uploadState

	if !loaded {
		if offset != 0 || len(chunk) < 2 {
			return
		}
		pathLen := int(binary.BigEndian.Uint16(chunk[:2]))
		if len(chunk) < 2+pathLen {
			return
		}
		filePath := sanitize(string(chunk[2 : 2+pathLen]))
		fileData := chunk[2+pathLen:]

		// Ensure parent dir exists
		_ = h.sftp.MkdirAll(path.Dir(filePath))

		if info, err := h.sftp.Stat(filePath); err == nil && !info.Mode().IsRegular() {
			h.sendUploadAck(channelID, requestID, 0, true, "target is not a regular file")
			return
		}
		spool := path.Join(path.Dir(filePath), fmt.Sprintf(".warnhack-upload-%d", time.Now().UnixNano()))
		f, err := h.sftp.OpenFile(spool, os.O_RDWR|os.O_CREATE|os.O_EXCL)
		if err != nil {
			h.sendUploadAck(channelID, requestID, 0, true, err.Error())
			return
		}
		state = &uploadState{file: f, spool: spool, target: filePath, total: totalSize}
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
			h.uploads.Delete(requestID)
			h.discard(state)
			h.sendUploadAck(channelID, requestID, state.written, true, "upload interrupted, please try again")
			return
		}
	}

	n, err := state.file.Write(chunk)
	state.written += int64(n)
	if err != nil {
		h.uploads.Delete(requestID)
		h.discard(state)
		slog.Error("SFTP upload failed", "path", state.target, "bytes", state.written, "error", err)
		h.sendUploadAck(channelID, requestID, state.written, true, "write failed: "+err.Error())
		return
	}
	if state.written < state.total && len(chunk) > 0 {
		h.sendUploadAck(channelID, requestID, state.written, false, "")
		return
	}

	h.uploads.Delete(requestID)
	errMsg := ""
	if err := h.commit(state); err != nil {
		slog.Error("SFTP upload failed", "path", state.target, "error", err)
		errMsg = "write failed: " + err.Error()
	}
	h.sendUploadAck(channelID, requestID, state.written, true, errMsg)
}

// commit puts a finished upload in place. A new file is renamed. An existing one
// is rewritten through its own inode, as the server agent does, so that it keeps
// its owner, mode and links.
func (h *FileHandler) commit(u *uploadState) error {
	if err := u.file.Close(); err != nil {
		_ = h.sftp.Remove(u.spool)
		return err
	}
	if _, err := h.sftp.Stat(u.target); errors.Is(err, os.ErrNotExist) {
		err := h.sftp.Rename(u.spool, u.target)
		if err != nil {
			_ = h.sftp.Remove(u.spool)
		}
		return err
	}
	if err := h.copyOnServer(u.spool, u.target, u.written); err != nil {
		// The target is damaged now; keep the only complete copy.
		return fmt.Errorf("%w (the complete upload is kept at %s)", err, u.spool)
	}
	_ = h.sftp.Remove(u.spool)
	return nil
}

// copyOnServer overwrites dst with src. SFTP cannot copy, so it lets the server
// do it, and sends the data around through this agent where that is not possible.
func (h *FileHandler) copyOnServer(src, dst string, size int64) error {
	if session, err := h.ssh.NewSession(); err == nil {
		err = session.Run("cat " + shellQuote(src) + " > " + shellQuote(dst))
		session.Close()
		if info, statErr := h.sftp.Stat(dst); err == nil && statErr == nil && info.Size() == size {
			return nil
		}
	}
	in, err := h.sftp.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := h.sftp.OpenFile(dst, os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func (h *FileHandler) handleOp(channelID uint32, payload []byte) {
	var req struct {
		Op        string `json:"op"`
		Path      string `json:"path"`
		RequestID string `json:"requestId"`
		NewPath   string `json:"newPath,omitempty"`
		Mode      string `json:"mode,omitempty"`
		Recursive bool   `json:"recursive,omitempty"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		h.sendOpResp(channelID, "", false, nil, err.Error())
		return
	}

	p := sanitize(req.Path)
	switch req.Op {
	case "mkdir":
		err := h.sftp.MkdirAll(p)
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, errStr(err))
	case "rm":
		err := h.sftp.Remove(p)
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, errStr(err))
	case "rename":
		err := h.sftp.Rename(p, sanitize(req.NewPath))
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, errStr(err))
	case "chmod":
		mode, err := parseOctal(req.Mode)
		if err != nil {
			h.sendOpResp(channelID, req.RequestID, false, nil, "invalid mode")
			return
		}
		err = h.sftp.Chmod(p, mode)
		h.sendOpResp(channelID, req.RequestID, err == nil, nil, errStr(err))
	case "stat":
		info, err := h.sftp.Stat(p)
		if err != nil {
			h.sendOpResp(channelID, req.RequestID, false, nil, err.Error())
			return
		}
		h.sendOpResp(channelID, req.RequestID, true, map[string]interface{}{
			"size": info.Size(), "mode": info.Mode().String(),
			"modTime": info.ModTime().UTC().Format(time.RFC3339), "isDir": info.IsDir(),
		}, "")
	default:
		h.sendOpResp(channelID, req.RequestID, false, nil, "unknown op: "+req.Op)
	}
}

// ─── Helpers ─────────────────────────────────────────────────

func (h *FileHandler) sendJSON(channelID uint32, frameType byte, data interface{}) {
	payload, _ := json.Marshal(data)
	_ = h.sendFrame(channelID, frameType, payload)
}

func (h *FileHandler) sendFrame(channelID uint32, frameType byte, payload []byte) error {
	buf := make([]byte, 9+len(payload))
	buf[0] = frameType
	binary.BigEndian.PutUint32(buf[1:5], channelID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[9:], payload)

	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conn.WriteMessage(websocket.BinaryMessage, buf)
}

func (h *FileHandler) sendFileData(channelID uint32, requestID string, offset, totalSize int64, chunk []byte) error {
	header := make([]byte, 32+len(chunk))
	copy(header[:16], padID(requestID))
	binary.BigEndian.PutUint64(header[16:24], uint64(offset))
	binary.BigEndian.PutUint64(header[24:32], uint64(totalSize))
	if len(chunk) > 0 {
		copy(header[32:], chunk)
	}
	return h.sendFrame(channelID, 0x13, header)
}

func (h *FileHandler) sendUploadAck(channelID uint32, requestID string, written int64, complete bool, errMsg string) {
	resp := map[string]interface{}{"requestId": requestID, "bytesWritten": written, "complete": complete}
	if errMsg != "" {
		resp["error"] = errMsg
	}
	h.sendJSON(channelID, 0x15, resp)
}

func (h *FileHandler) sendError(channelID uint32, requestID, msg string) {
	h.sendJSON(channelID, 0x17, map[string]interface{}{
		"requestId": requestID, "success": false, "error": msg,
	})
}

func (h *FileHandler) sendOpResp(channelID uint32, requestID string, success bool, result interface{}, errMsg string) {
	resp := map[string]interface{}{"requestId": requestID, "success": success}
	if result != nil {
		resp["result"] = result
	}
	if errMsg != "" {
		resp["error"] = errMsg
	}
	h.sendJSON(channelID, 0x17, resp)
}

func sanitize(p string) string {
	if p == "" {
		return "/"
	}
	cleaned := path.Clean(p)
	// Clean leaves ".." only at the front of a relative path. A name such as
	// "notes..txt" is fine; it used to be turned into "/".
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "/"
	}
	return cleaned
}

func padID(id string) []byte {
	buf := make([]byte, 16)
	copy(buf, []byte(id))
	return buf
}

func errStr(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

func parseOctal(s string) (os.FileMode, error) {
	v := int64(0)
	for _, c := range s {
		if c < '0' || c > '7' {
			return 0, fmt.Errorf("invalid octal")
		}
		v = v*8 + int64(c-'0')
	}
	return os.FileMode(v), nil
}
