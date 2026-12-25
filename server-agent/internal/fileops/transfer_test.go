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
