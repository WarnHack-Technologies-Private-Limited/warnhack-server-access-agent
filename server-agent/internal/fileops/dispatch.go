package fileops

import (
	"log/slog"
	"sync"
	"time"
)

// Frame types this package serves.
const (
	typeList     = 0x10
	typeDownload = 0x12
	typeUpload   = 0x14
	typeOp       = 0x16
)

const (
	// maxQueued bounds what waits for a slow disk, per channel.
	maxQueued = 8 << 20
	// queueWait is how long a full queue holds the caller back. That slows down
	// an upload that is faster than the disk, and stays well below the read
	// deadline of the gateway connection.
	queueWait = 20 * time.Second
	// cleanupWait bounds the wait for a disk that does not answer.
	cleanupWait = 2 * time.Second
)

// worker runs the requests of one channel in order.
type worker struct {
	jobs    []func()
	bytes   int
	stuck   bool // did not make room within queueWait
	changed chan struct{}
}

// Dispatch handles one file frame without blocking the caller, which reads the
// connection every terminal on the server shares. One directory on a network
// mount that has gone away used to take the whole agent offline.
func (h *Handler) Dispatch(frameType byte, channelID uint32, payload []byte) {
	var handle func(uint32, []byte)
	switch frameType {
	case typeList:
		handle = h.HandleFileList
	case typeDownload:
		handle = h.HandleFileDownload
	case typeUpload:
		handle = h.HandleFileUpload
	case typeOp:
		handle = h.HandleFileOp
	default:
		return
	}
	if !h.enqueue(channelID, len(payload), func() { handle(channelID, payload) }) {
		h.refuse(frameType, channelID, payload)
	}
}

func (h *Handler) enqueue(channelID uint32, size int, job func()) bool {
	var timeout <-chan time.Time
	for {
		h.workersMu.Lock()
		w := h.workers[channelID]
		if w == nil {
			w = &worker{changed: make(chan struct{})}
			h.workers[channelID] = w
			go h.work(channelID, w)
		}
		if w.bytes == 0 || w.bytes+size <= maxQueued {
			w.jobs = append(w.jobs, func() { job(); h.done(w, size) })
			w.bytes += size
			h.workersMu.Unlock()
			return true
		}
		if w.stuck {
			h.workersMu.Unlock()
			return false
		}
		changed := w.changed
		h.workersMu.Unlock()

		if timeout == nil {
			timeout = time.After(queueWait)
		}
		select {
		case <-changed:
		case <-timeout:
			slog.Warn("File transfer stopped: the disk does not keep up", "channelId", channelID)
			h.workersMu.Lock()
			w.stuck = true
			h.workersMu.Unlock()
			return false
		}
	}
}

func (h *Handler) done(w *worker, size int) {
	h.workersMu.Lock()
	defer h.workersMu.Unlock()
	w.bytes -= size
	close(w.changed)
	w.changed = make(chan struct{})
}

func (h *Handler) work(channelID uint32, w *worker) {
	for {
		h.workersMu.Lock()
		if len(w.jobs) == 0 {
			delete(h.workers, channelID)
			h.workersMu.Unlock()
			return
		}
		job := w.jobs[0]
		w.jobs = w.jobs[1:]
		h.workersMu.Unlock()
		job()
	}
}

// refuse answers a frame that will not be handled. Later chunks of an upload
// that lost one must not be written either, see the offset check.
func (h *Handler) refuse(frameType byte, channelID uint32, payload []byte) {
	const reason = "the disk on this server is not responding"
	if frameType == typeUpload {
		if len(payload) >= 16 {
			h.sendUploadAck(channelID, trimRequestID(payload[:16]), 0, true, reason)
		}
		return
	}
	id := requestIDOf(payload)
	if frameType == typeList {
		h.sendJSON(channelID, 0x11, map[string]interface{}{"requestId": id, "entries": []interface{}{}, "error": reason})
		return
	}
	h.sendError(channelID, id, reason)
}

// CloseChannel drops the unfinished transfers of one channel, after the
// requests that came before.
func (h *Handler) CloseChannel(channelID uint32) {
	h.cancelDownloads(func(id uint32) bool { return id == channelID })
	h.afterQueued(channelID, func() { h.dropUploads(channelID) })
}

// Cleanup drops every unfinished transfer, when the connection is gone.
func (h *Handler) Cleanup() {
	h.cancelDownloads(func(uint32) bool { return true })

	channels := map[uint32]bool{}
	h.uploads.Range(func(_, v interface{}) bool { channels[v.(*uploadState).channelID] = true; return true })
	h.workersMu.Lock()
	for id := range h.workers {
		channels[id] = true
	}
	h.workersMu.Unlock()

	var wg sync.WaitGroup
	for id := range channels {
		wg.Add(1)
		h.afterQueued(id, func() { defer wg.Done(); h.dropUploads(id) })
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(cleanupWait):
	}
}

// afterQueued runs job behind the channel's queued requests, or now if there
// are none. Unlike enqueue it is never refused.
func (h *Handler) afterQueued(channelID uint32, job func()) {
	h.workersMu.Lock()
	if w := h.workers[channelID]; w != nil {
		w.jobs = append(w.jobs, job)
		h.workersMu.Unlock()
		return
	}
	h.workersMu.Unlock()
	job()
}

func (h *Handler) dropUploads(channelID uint32) {
	var unfinished []*uploadState
	h.uploads.Range(func(key, value interface{}) bool {
		if state := value.(*uploadState); state.channelID == channelID {
			h.uploads.Delete(key)
			unfinished = append(unfinished, state)
		}
		return true
	})
	if len(unfinished) == 0 {
		return
	}
	_ = h.as(func() {
		for _, state := range unfinished {
			state.discard()
		}
	})
}

func (h *Handler) cancelDownloads(match func(channelID uint32) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for d := range h.downloads {
		if match(d.channelID) {
			d.cancelled.Store(true)
		}
	}
}
