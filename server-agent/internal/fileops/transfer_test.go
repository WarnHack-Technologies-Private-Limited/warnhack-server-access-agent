package fileops

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type ack struct {
	BytesWritten int64  `json:"bytesWritten"`
	Complete     bool   `json:"complete"`
	Error        string `json:"error"`
}

func uploadChunk(id string, offset, total int, path string, data string) []byte {
	buf := make([]byte, 32)
	copy(buf, id)
	binary.BigEndian.PutUint64(buf[16:], uint64(offset))
	binary.BigEndian.PutUint64(buf[24:], uint64(total))
	if offset == 0 {
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(path)))
		buf = append(buf, path...)
	}
	return append(buf, data...)
}

func newAckHandler() (*Handler, chan ack) {
	acks := make(chan ack, 16)
	return NewHandler(func(_ uint32, data []byte) error {
		var a ack
		_ = json.Unmarshal(data[9:], &a)
		acks <- a
		return nil
	}), acks
}

func nextAck(t *testing.T, acks chan ack) ack {
	t.Helper()
	select {
	case a := <-acks:
		return a
	case <-time.After(5 * time.Second):
		t.Fatal("no ack")
		return ack{}
	}
}

func onlyFile(t *testing.T, dir, name string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != name {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

func TestUploadReplacesOnlyWhenComplete(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(target, []byte("old content"), 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(target)
	h, acks := newAckHandler()

	h.HandleFileUpload(7, uploadChunk("r1", 0, 6, target, "new"))
	if a := nextAck(t, acks); a.Complete || a.BytesWritten != 3 {
		t.Fatalf("first ack %+v", a)
	}
	if b, _ := os.ReadFile(target); string(b) != "old content" {
		t.Fatalf("target changed before the upload finished: %q", b)
	}
	h.HandleFileUpload(7, uploadChunk("r1", 3, 6, "", "est"))
	if a := nextAck(t, acks); !a.Complete || a.Error != "" || a.BytesWritten != 6 {
		t.Fatalf("last ack %+v", a)
	}
	after, _ := os.Stat(target)
	if b, _ := os.ReadFile(target); string(b) != "newest" {
		t.Fatalf("got %q", b)
	}
	if !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Fatal("inode or mode changed")
	}
	onlyFile(t, dir, "app.conf")
}

func TestUploadNewAndEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{"new.txt": "hi", "empty": ""} {
		h, acks := newAckHandler()
		target := filepath.Join(dir, name)
		h.HandleFileUpload(1, uploadChunk("r", 0, len(data), target, data))
		if a := nextAck(t, acks); !a.Complete || a.Error != "" {
			t.Fatalf("%s: %+v", name, a)
		}
		if b, err := os.ReadFile(target); err != nil || string(b) != data {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
}

func TestInterruptedUploadLeavesNoTrace(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep")
	_ = os.WriteFile(target, []byte("keep"), 0644)
	h, acks := newAckHandler()
	h.HandleFileUpload(7, uploadChunk("r1", 0, 100, target, "partial"))
	nextAck(t, acks)
	h.CloseChannel(8) // another channel
	if n, _ := filepath.Glob(filepath.Join(dir, ".warnhack-upload-*")); len(n) != 1 {
		t.Fatal("closing another channel dropped this upload")
	}
	h.CloseChannel(7)
	onlyFile(t, dir, "keep")
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatalf("got %q", b)
	}
}

func TestUploadReportsWriteErrors(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip(err)
	}
	f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	h, acks := newAckHandler()
	// discard() removes the spool by name; point it at a harmless one.
	spool, _ := os.CreateTemp(t.TempDir(), "x")
	spool.Close()
	h.uploads.Store("r1", &uploadState{channelID: 1, file: os.NewFile(uintptr(fd), spool.Name()), spool: place{name: spool.Name()}, target: place{name: "/x"}, written: 3, total: 10})
	h.HandleFileUpload(1, uploadChunk("r1", 3, 10, "", "data"))
	if a := nextAck(t, acks); !a.Complete || !strings.Contains(a.Error, "no space left") {
		t.Fatalf("got %+v", a)
	}
}

func TestDownloadStopsWhenNobodyReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, make([]byte, 100*chunkSize), 0644); err != nil {
		t.Fatal(err)
	}
	req, _ := json.Marshal(map[string]string{"path": path, "requestId": "r"})
	idle := func(h *Handler) bool { h.mu.Lock(); defer h.mu.Unlock(); return len(h.downloads) == 0 }

	for _, name := range []string{"send fails", "channel closed"} {
		var sent atomic.Int32
		var h *Handler
		h = NewHandler(func(ch uint32, _ []byte) error {
			if sent.Add(1) == 3 {
				if name == "send fails" {
					return errors.New("gone")
				}
				h.CloseChannel(ch)
			}
			return nil
		})
		h.HandleFileDownload(5, req)
		for deadline := time.Now().Add(5 * time.Second); !idle(h); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("download still running")
			}
		}
		if n := sent.Load(); n != 3 {
			t.Errorf("%s: sent %d frames, want 3", name, n)
		}
	}
}

// getPart asks for one part and returns its bytes with the answer after them.
func getPart(t *testing.T, req downloadRequest) (string, downloadPart, string) {
	t.Helper()
	type answer struct {
		Part  *downloadPart `json:"part"`
		Error string        `json:"error"`
	}
	var data []byte
	next := req.Offset
	done := make(chan answer, 1)
	h := NewHandler(func(_ uint32, frame []byte) error {
		if frame[0] == 0x13 {
			if at := int64(binary.BigEndian.Uint64(frame[9+16:])); at != next {
				t.Errorf("chunk at %d, want %d", at, next)
			}
			data = append(data, frame[9+32:]...)
			next += int64(len(frame) - 9 - 32)
			return nil
		}
		var a answer
		_ = json.Unmarshal(frame[9:], &a)
		done <- a
		return nil
	})
	payload, _ := json.Marshal(req)
	h.HandleFileDownload(5, payload)
	select {
	case a := <-done:
		if a.Part == nil {
			return string(data), downloadPart{}, a.Error
		}
		return string(data), *a.Part, a.Error
	case <-time.After(5 * time.Second):
		t.Fatal("no answer after the part")
		return "", downloadPart{}, ""
	}
}

func TestDownloadInParts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	content := strings.Repeat("0123456789", 3*chunkSize/10)
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	var got string
	var file string
	for parts := 0; ; parts++ {
		data, part, msg := getPart(t, downloadRequest{Path: path, RequestID: "r", Offset: int64(len(got)), Length: chunkSize + 7, File: file})
		if msg != "" || part.Size != int64(len(content)) || part.Next != int64(len(got)+len(data)) || part.File == "" {
			t.Fatalf("part %d: %+v %q", parts, part, msg)
		}
		got, file = got+data, part.File
		if part.End {
			break
		}
		if len(data) != chunkSize+7 || parts > 5 {
			t.Fatalf("part %d has %d bytes", parts, len(data))
		}
	}
	if got != content {
		t.Fatal("the parts do not make up the file")
	}

	// A log that grows is still the same file; one that was rotated away is not.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("more")
	f.Close()
	if data, part, msg := getPart(t, downloadRequest{Path: path, RequestID: "r", Offset: int64(len(content)), Length: 100, File: file}); data != "more" || !part.End || msg != "" {
		t.Fatalf("%q %+v %q", data, part, msg)
	}
	_ = os.Rename(path, path+".1")
	_ = os.WriteFile(path, []byte(content), 0644)
	if data, _, msg := getPart(t, downloadRequest{Path: path, RequestID: "r", Offset: 10, Length: 100, File: file}); data != "" || !strings.Contains(msg, "replaced") {
		t.Fatalf("another file under the name: %q %q", data, msg)
	}
}

func TestDownloadPartIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, make([]byte, maxPart+chunkSize), 0644); err != nil {
		t.Fatal(err)
	}
	data, part, msg := getPart(t, downloadRequest{Path: path, RequestID: "r", Length: 1 << 40})
	if len(data) != maxPart || part.End || msg != "" {
		t.Fatalf("%d bytes %+v %q", len(data), part, msg)
	}
	if data, part, msg := getPart(t, downloadRequest{Path: path, RequestID: "r", Offset: 1 << 40, Length: 10}); data != "" || !part.End || msg != "" {
		t.Fatalf("past the end: %d bytes %+v %q", len(data), part, msg)
	}
}
