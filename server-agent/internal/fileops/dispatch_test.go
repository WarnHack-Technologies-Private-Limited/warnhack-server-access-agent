package fileops

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func request(path, id string) []byte {
	b, _ := json.Marshal(map[string]string{"path": path, "requestId": id})
	return b
}

// A disk that does not answer must hold up neither the connection nor the
// other channels. The first reply that never returns stands in for it.
func TestDispatchDoesNotBlockTheConnection(t *testing.T) {
	hang := make(chan struct{})
	replies := make(chan uint32, 8)
	h := NewHandler(func(ch uint32, _ []byte) error {
		if ch == 1 {
			<-hang
		}
		replies <- ch
		return nil
	})
	dir := t.TempDir()
	start := time.Now()
	for i := 0; i < 20; i++ {
		h.Dispatch(typeList, 1, request(dir, "a"))
	}
	h.Dispatch(typeList, 2, request(dir, "b"))
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the caller was blocked for %s", took)
	}
	select {
	case ch := <-replies:
		if ch != 2 {
			t.Fatalf("reply for channel %d", ch)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("another channel got no answer")
	}
	start = time.Now()
	h.Cleanup()
	if took := time.Since(start); took > cleanupWait+time.Second {
		t.Fatalf("cleanup waited %s", took)
	}
	close(hang)
}

func TestDispatchKeepsChunksInOrder(t *testing.T) {
	h, acks := newAckHandler()
	dir := t.TempDir()
	want := make([]byte, 0, 300*1000)
	const chunk = 1000
	for ch := uint32(1); ch <= 4; ch++ {
		go func() { // each channel has its own connection-side caller here
			id := string(rune('a' + ch))
			for i := 0; i < 300; i++ {
				h.Dispatch(typeUpload, ch, uploadChunk(id, i*chunk, 300*chunk, filepath.Join(dir, id), strings.Repeat(string(rune('0'+i%10)), chunk)))
			}
		}()
	}
	for i := 0; i < 300; i++ {
		want = append(want, bytes.Repeat([]byte{byte('0' + i%10)}, chunk)...)
	}
	for complete := 0; complete < 4; {
		if a := nextAck(t, acks); a.Complete {
			if a.Error != "" {
				t.Fatal(a.Error)
			}
			complete++
		}
	}
	for ch := 1; ch <= 4; ch++ {
		if got, _ := os.ReadFile(filepath.Join(dir, string(rune('a'+ch)))); !bytes.Equal(got, want) {
			t.Fatalf("channel %d: content differs (%d bytes)", ch, len(got))
		}
	}
}

// Closing right after the last chunk must not lose the upload.
func TestCloseAfterTheLastChunkKeepsTheUpload(t *testing.T) {
	h, _ := newAckHandler()
	dir := t.TempDir()
	target := filepath.Join(dir, "f")
	h.Dispatch(typeUpload, 1, uploadChunk("r", 0, 6, target, "abc"))
	h.Dispatch(typeUpload, 1, uploadChunk("r", 3, 6, "", "def"))
	h.Cleanup()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if b, _ := os.ReadFile(target); string(b) == "abcdef" {
			onlyFile(t, dir, "f")
			return
		}
	}
	t.Fatal("upload lost")
}

func TestUploadWithAMissingPartIsRefused(t *testing.T) {
	h, acks := newAckHandler()
	dir := t.TempDir()
	target := filepath.Join(dir, "f")
	_ = os.WriteFile(target, []byte("original"), 0644)
	h.HandleFileUpload(1, uploadChunk("r", 0, 9, target, "abc"))
	nextAck(t, acks)
	h.HandleFileUpload(1, uploadChunk("r", 6, 9, "", "ghi"))
	if a := nextAck(t, acks); !a.Complete || a.Error == "" {
		t.Fatalf("got %+v", a)
	}
	onlyFile(t, dir, "f")
	if b, _ := os.ReadFile(target); string(b) != "original" {
		t.Fatalf("target changed to %q", b)
	}
}

func TestDownloadRefusesPipesAndReportsShrunkFiles(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Skip(err)
	}
	big := filepath.Join(dir, "big")
	_ = os.WriteFile(big, make([]byte, 20*chunkSize), 0644)

	var last string
	types := make(chan byte, 64)
	first := true
	h := NewHandler(func(_ uint32, data []byte) error {
		if data[0] == 0x13 && first {
			first = false
			_ = os.Truncate(big, 10) // the log was rotated meanwhile
		}
		if data[0] == 0x17 {
			last = string(data[9:])
		}
		if data[0] == 0x13 && len(data) == 9+32 && binary.BigEndian.Uint64(data[25:33]) > 0 {
			t.Error("a cut-off download was reported as complete")
		}
		types <- data[0]
		return nil
	})
	done := make(chan struct{})
	go func() { h.HandleFileDownload(1, request(pipe, "p")); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("opening a named pipe blocked")
	}
	if typ := <-types; typ != 0x17 {
		t.Fatalf("pipe: frame 0x%02x", typ)
	}
	h.HandleFileDownload(1, request(big, "b"))
	for {
		select {
		case typ := <-types:
			if typ == 0x17 {
				if !strings.Contains(last, "shorter") {
					t.Fatal(last)
				}
				return
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no error for a file that shrank")
		}
	}
}
