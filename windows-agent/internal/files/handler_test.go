package files

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/gateway"
)

// dirFS stands in for the Windows user filesystem: drive C: is <root>/C and each alias is
// <root>/home/<Alias>. Do runs inline — impersonation is the Windows FS's job, tested by build.
// It records the hidden attribute per path so tests can check uploads end up visible.
type dirFS struct {
	root   string
	mu     sync.Mutex
	hidden map[string]bool
}

func (d *dirFS) Do(fn func() error) error { return fn() }

func (d *dirFS) SetHidden(native string, hidden bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.hidden == nil {
		d.hidden = map[string]bool{}
	}
	d.hidden[native] = hidden
	return nil
}

// isHidden reports the last hidden value set on a path, and whether one was set at all.
func (d *dirFS) isHidden(native string) (hidden, known bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	hidden, known = d.hidden[native]
	return
}

func (d *dirFS) Roots() ([]Root, error) {
	return []Root{
		{Name: AliasDesktop, Native: filepath.Join(d.root, "home", AliasDesktop)},
		{Name: AliasHome, Native: filepath.Join(d.root, "home", AliasHome)},
		{Name: "C:", Native: filepath.Join(d.root, "C")},
	}, nil
}

func (d *dirFS) Resolve(v VPath) (string, error) {
	var base string
	switch v.Kind {
	case KindDrive:
		if v.Drive != 'C' {
			return "", os.ErrNotExist
		}
		base = filepath.Join(d.root, "C")
	case KindAlias:
		base = filepath.Join(d.root, "home", v.Alias)
	default:
		return "", ErrBadPath
	}
	return filepath.Join(append([]string{base}, v.Segments...)...), nil
}

type harness struct {
	t    *testing.T
	fs   *dirFS
	h    *Handler
	mu   sync.Mutex
	sent []*gateway.Frame
}

const testChan = 7

func newHarness(t *testing.T) *harness {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"C", "home/Desktop", "home/Home"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	hn := &harness{t: t, fs: &dirFS{root: root}}
	hn.h = NewHandler(hn.fs, func(raw []byte) error {
		f, err := gateway.Decode(raw)
		if err != nil {
			t.Errorf("handler sent an undecodable frame: %v", err)
			return nil
		}
		cp := *f
		cp.Payload = append([]byte(nil), f.Payload...)
		hn.mu.Lock()
		hn.sent = append(hn.sent, &cp)
		hn.mu.Unlock()
		return nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	hn.h.OpenChannel(testChan, "user-1", "User One")
	t.Cleanup(hn.h.CloseAll)
	return hn
}

func (hn *harness) frame(t byte, payload []byte) {
	hn.h.HandleFrame(&gateway.Frame{Type: t, ChannelID: testChan, Payload: payload})
}

func (hn *harness) jsonFrame(t byte, body any) {
	b, _ := json.Marshal(body)
	hn.frame(t, b)
}

// last returns the most recent sent frame of a type, decoded as JSON.
func (hn *harness) last(t byte) map[string]any {
	hn.t.Helper()
	hn.mu.Lock()
	defer hn.mu.Unlock()
	for i := len(hn.sent) - 1; i >= 0; i-- {
		if hn.sent[i].Type == t {
			var m map[string]any
			if err := json.Unmarshal(hn.sent[i].Payload, &m); err != nil {
				hn.t.Fatalf("frame 0x%02x is not JSON: %v", t, err)
			}
			return m
		}
	}
	hn.t.Fatalf("no frame of type 0x%02x was sent", t)
	return nil
}

func (hn *harness) native(rel string) string { return filepath.Join(hn.fs.root, rel) }

// upload replicates the web app's chunking exactly.
func (hn *harness) upload(requestID, vpath string, content []byte, chunk int) {
	rid := make([]byte, 16)
	copy(rid, requestID)
	path := []byte(vpath)
	total := uint64(len(content))

	first := chunk - 2 - len(path)
	if first > len(content) {
		first = len(content)
	}
	p := make([]byte, 32+2+len(path)+first)
	copy(p, rid)
	binary.BigEndian.PutUint64(p[16:], 0)
	binary.BigEndian.PutUint64(p[24:], total)
	binary.BigEndian.PutUint16(p[32:], uint16(len(path)))
	copy(p[34:], path)
	copy(p[34+len(path):], content[:first])
	hn.frame(gateway.TypeFileUpload, p)

	for off := first; off < len(content); {
		end := off + chunk
		if end > len(content) {
			end = len(content)
		}
		hn.uploadChunk(requestID, uint64(off), total, content[off:end])
		off = end
	}
}

func (hn *harness) uploadChunk(requestID string, offset, total uint64, data []byte) {
	p := make([]byte, 32+len(data))
	copy(p, requestID)
	binary.BigEndian.PutUint64(p[16:], offset)
	binary.BigEndian.PutUint64(p[24:], total)
	copy(p[32:], data)
	hn.frame(gateway.TypeFileUpload, p)
}

func (hn *harness) noTempFiles(dir string) {
	hn.t.Helper()
	entries, _ := os.ReadDir(hn.native(dir))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempPrefix) {
			hn.t.Errorf("temp file %s left behind in %s", e.Name(), dir)
		}
	}
}

// ─── FILE_LIST ──────────────────────────────────────────────

func TestListRootShowsAliasesThenDrives(t *testing.T) {
	hn := newHarness(t)
	hn.jsonFrame(gateway.TypeFileList, map[string]any{"path": "/", "requestId": "r1"})
	resp := hn.last(gateway.TypeFileListResp)
	entries := resp["entries"].([]any)
	var names []string
	for _, e := range entries {
		m := e.(map[string]any)
		names = append(names, m["name"].(string))
		if m["isDir"] != true {
			t.Errorf("root entry %v is not a directory", m["name"])
		}
	}
	if strings.Join(names, ",") != "Desktop,Home,C:" {
		t.Fatalf("root = %v", names)
	}
}

func TestListHidesUploadTempFiles(t *testing.T) {
	hn := newHarness(t)
	os.WriteFile(hn.native("home/Desktop/a.txt"), []byte("hi"), 0o644)
	os.WriteFile(hn.native("home/Desktop/"+tempPrefix+"x.part"), []byte("partial"), 0o644)
	os.Mkdir(hn.native("home/Desktop/sub"), 0o755)

	hn.jsonFrame(gateway.TypeFileList, map[string]any{"path": "/Desktop", "requestId": "r1"})
	resp := hn.last(gateway.TypeFileListResp)
	if resp["error"] != nil {
		t.Fatalf("error: %v", resp["error"])
	}
	got := map[string]bool{}
	for _, e := range resp["entries"].([]any) {
		m := e.(map[string]any)
		got[m["name"].(string)] = m["isDir"].(bool)
	}
	if len(got) != 2 || got["a.txt"] != false || got["sub"] != true {
		t.Fatalf("entries = %v", got)
	}
}

func TestListRefusesTraversalAndMissing(t *testing.T) {
	hn := newHarness(t)
	hn.jsonFrame(gateway.TypeFileList, map[string]any{"path": "/Desktop/../../etc", "requestId": "r1"})
	if e := hn.last(gateway.TypeFileListResp)["error"]; e == nil || !strings.Contains(e.(string), "not allowed") {
		t.Fatalf("traversal error = %v", e)
	}
	hn.jsonFrame(gateway.TypeFileList, map[string]any{"path": "/C:/nope", "requestId": "r2"})
	if e := hn.last(gateway.TypeFileListResp)["error"]; e != "path not found" {
		t.Fatalf("missing error = %v", e)
	}
}

// ─── FILE_UPLOAD ────────────────────────────────────────────

func TestUploadMultiChunk(t *testing.T) {
	hn := newHarness(t)
	content := bytes.Repeat([]byte("0123456789"), 30_000) // 300 KB, several 64 KB chunks
	hn.upload("req-multi", "/Desktop/big.bin", content, chunkSize)

	ack := hn.last(gateway.TypeFileUploadAck)
	if ack["complete"] != true || ack["error"] != nil {
		t.Fatalf("final ack = %v", ack)
	}
	if int(ack["bytesWritten"].(float64)) != len(content) {
		t.Fatalf("bytesWritten = %v", ack["bytesWritten"])
	}
	got, err := os.ReadFile(hn.native("home/Desktop/big.bin"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("file content mismatch (err %v, %d bytes)", err, len(got))
	}
	hn.noTempFiles("home/Desktop")

	// The temp file is hidden and Windows keeps attributes across a rename, so the final file
	// must be explicitly un-hidden — or it arrives invisible on the user's desktop (found on the
	// real test PC in the first 4.28.0 build).
	if hidden, known := hn.fs.isHidden(hn.native("home/Desktop/big.bin")); !known || hidden {
		t.Fatalf("uploaded file hidden=%v (attribute set: %v); want explicitly visible", hidden, known)
	}
}

func TestUploadEmptyFile(t *testing.T) {
	hn := newHarness(t)
	hn.upload("req-empty", "/Desktop/empty.txt", nil, chunkSize)
	if ack := hn.last(gateway.TypeFileUploadAck); ack["complete"] != true {
		t.Fatalf("ack = %v", ack)
	}
	if info, err := os.Stat(hn.native("home/Desktop/empty.txt")); err != nil || info.Size() != 0 {
		t.Fatalf("empty file: %v %v", info, err)
	}
}

func TestUploadCreatesParentFolders(t *testing.T) {
	hn := newHarness(t)
	hn.upload("req-tree", "/Desktop/photos/2026/a.jpg", []byte("jpeg"), chunkSize)
	if got, err := os.ReadFile(hn.native("home/Desktop/photos/2026/a.jpg")); err != nil || string(got) != "jpeg" {
		t.Fatalf("nested upload: %q %v", got, err)
	}
}

func TestUploadReplacesExistingOnlyWhenComplete(t *testing.T) {
	hn := newHarness(t)
	target := hn.native("home/Desktop/doc.txt")
	os.WriteFile(target, []byte("old"), 0o644)

	content := bytes.Repeat([]byte("n"), 200_000)
	rid := make([]byte, 16)
	copy(rid, "req-replace")
	path := []byte("/Desktop/doc.txt")
	first := chunkSize - 2 - len(path)
	p := make([]byte, 32+2+len(path)+first)
	copy(p, rid)
	binary.BigEndian.PutUint64(p[24:], uint64(len(content)))
	binary.BigEndian.PutUint16(p[32:], uint16(len(path)))
	copy(p[34:], path)
	copy(p[34+len(path):], content[:first])
	hn.frame(gateway.TypeFileUpload, p)

	// Mid-upload, the original is untouched.
	if got, _ := os.ReadFile(target); string(got) != "old" {
		t.Fatalf("original changed mid-upload: %q", got)
	}
	hn.uploadChunk("req-replace", uint64(first), uint64(len(content)), content[first:])
	if got, _ := os.ReadFile(target); !bytes.Equal(got, content) {
		t.Fatalf("not replaced after completion")
	}
}

func TestUploadOutOfOrderFailsAndCleansUp(t *testing.T) {
	hn := newHarness(t)
	content := bytes.Repeat([]byte("x"), 200_000)
	rid := make([]byte, 16)
	copy(rid, "req-ooo")
	path := []byte("/Desktop/x.bin")
	p := make([]byte, 32+2+len(path)+100)
	copy(p, rid)
	binary.BigEndian.PutUint64(p[24:], uint64(len(content)))
	binary.BigEndian.PutUint16(p[32:], uint16(len(path)))
	copy(p[34:], path)
	hn.frame(gateway.TypeFileUpload, p)

	hn.uploadChunk("req-ooo", 5000, uint64(len(content)), content[:100]) // gap
	ack := hn.last(gateway.TypeFileUploadAck)
	if ack["error"] == nil || !strings.Contains(ack["error"].(string), "out of order") {
		t.Fatalf("ack = %v", ack)
	}
	if _, err := os.Stat(hn.native("home/Desktop/x.bin")); err == nil {
		t.Fatal("a failed upload left a final file")
	}
	hn.noTempFiles("home/Desktop")
}

func TestUploadLargerThanDeclaredFails(t *testing.T) {
	hn := newHarness(t)
	rid := make([]byte, 16)
	copy(rid, "req-big")
	path := []byte("/Desktop/y.bin")
	p := make([]byte, 32+2+len(path)+50)
	copy(p, rid)
	binary.BigEndian.PutUint64(p[24:], 10) // declares 10 bytes, sends 50
	binary.BigEndian.PutUint16(p[32:], uint16(len(path)))
	copy(p[34:], path)
	hn.frame(gateway.TypeFileUpload, p)
	if ack := hn.last(gateway.TypeFileUploadAck); ack["error"] == nil {
		t.Fatalf("ack = %v", ack)
	}
	hn.noTempFiles("home/Desktop")
}

func TestUploadRefusesRootsAndBadPaths(t *testing.T) {
	hn := newHarness(t)
	for _, p := range []string{"/C:", "/Desktop", "/Desktop/../x", "/Desktop/a:stream", "/Desktop/CON"} {
		hn.upload("req-"+p, p, []byte("x"), chunkSize)
		if ack := hn.last(gateway.TypeFileUploadAck); ack["error"] == nil {
			t.Errorf("upload to %q accepted: %v", p, ack)
		}
	}
}

func TestChannelCloseAbandonsUpload(t *testing.T) {
	hn := newHarness(t)
	content := bytes.Repeat([]byte("z"), 200_000)
	rid := make([]byte, 16)
	copy(rid, "req-close")
	path := []byte("/Desktop/z.bin")
	p := make([]byte, 32+2+len(path)+10)
	copy(p, rid)
	binary.BigEndian.PutUint64(p[24:], uint64(len(content)))
	binary.BigEndian.PutUint16(p[32:], uint16(len(path)))
	copy(p[34:], path)
	hn.frame(gateway.TypeFileUpload, p)

	hn.h.CloseChannel(testChan)
	if _, err := os.Stat(hn.native("home/Desktop/z.bin")); err == nil {
		t.Fatal("closed channel left a final file")
	}
	hn.noTempFiles("home/Desktop")
	if hn.h.IsOpen(testChan) {
		t.Fatal("channel still open")
	}
}

func TestStalledUploadIsAbandoned(t *testing.T) {
	old := uploadIdleTimeout
	uploadIdleTimeout = 50 * time.Millisecond
	defer func() { uploadIdleTimeout = old }()

	hn := newHarness(t)
	rid := make([]byte, 16)
	copy(rid, "req-stall")
	path := []byte("/Desktop/s.bin")
	p := make([]byte, 32+2+len(path)+10)
	copy(p, rid)
	binary.BigEndian.PutUint64(p[24:], 1000)
	binary.BigEndian.PutUint16(p[32:], uint16(len(path)))
	copy(p[34:], path)
	hn.frame(gateway.TypeFileUpload, p)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hn.mu.Lock()
		var stalled bool
		for _, f := range hn.sent {
			if f.Type == gateway.TypeFileUploadAck && bytes.Contains(f.Payload, []byte("stalled")) {
				stalled = true
			}
		}
		hn.mu.Unlock()
		if stalled {
			hn.noTempFiles("home/Desktop")
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("stalled upload was not abandoned")
}

// ─── FILE_DOWNLOAD ──────────────────────────────────────────

func TestDownloadStreamsWholeFile(t *testing.T) {
	hn := newHarness(t)
	content := bytes.Repeat([]byte("abcdefgh"), 40_000) // 320 KB
	os.WriteFile(hn.native("C/data.bin"), content, 0o644)

	hn.jsonFrame(gateway.TypeFileDownload, map[string]any{"path": "/C:/data.bin", "requestId": "dl1"})

	var got []byte
	deadline := time.Now().Add(3 * time.Second)
	for {
		hn.mu.Lock()
		got = got[:0]
		done := false
		for _, f := range hn.sent {
			if f.Type != gateway.TypeFileData || len(f.Payload) < 32 {
				continue
			}
			if strings.TrimRight(string(f.Payload[:16]), "\x00") != "dl1" {
				continue
			}
			if total := binary.BigEndian.Uint64(f.Payload[24:32]); total != uint64(len(content)) {
				t.Errorf("total = %d", total)
			}
			if len(f.Payload) == 32 {
				done = true
			}
			got = append(got, f.Payload[32:]...)
		}
		hn.mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("download never sent its end marker")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("downloaded %d bytes, want %d", len(got), len(content))
	}
}

func TestDownloadInParts(t *testing.T) {
	hn := newHarness(t)
	content := bytes.Repeat([]byte("abcdefgh"), 20_000) // 160 KB
	os.WriteFile(hn.native("C/data.bin"), content, 0o644)

	type answer struct {
		Part *struct {
			Next, Size int64
			End        bool
			File       string
		}
		Error string
	}
	ask := func(id string, offset, length int, file string) ([]byte, answer) {
		t.Helper()
		hn.jsonFrame(gateway.TypeFileDownload, map[string]any{"path": "/C:/data.bin", "requestId": id, "offset": offset, "length": length, "file": file})
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			var data []byte
			hn.mu.Lock()
			for _, f := range hn.sent {
				if f.Type == gateway.TypeFileData && strings.TrimRight(string(f.Payload[:16]), "\x00") == id {
					data = append(data, f.Payload[32:]...)
				}
				if f.Type == gateway.TypeFileOpResp && bytes.Contains(f.Payload, []byte(`"`+id+`"`)) {
					var a answer
					_ = json.Unmarshal(f.Payload, &a)
					hn.mu.Unlock()
					return data, a
				}
			}
			hn.mu.Unlock()
		}
		t.Fatal("no answer after the part")
		return nil, answer{}
	}

	first, a := ask("p1", 0, 100_000, "")
	if a.Part == nil || a.Part.End || a.Part.Next != 100_000 || a.Part.Size != int64(len(content)) || a.Part.File == "" {
		t.Fatalf("%+v", a)
	}
	second, b := ask("p2", 100_000, 100_000, a.Part.File)
	if b.Part == nil || !b.Part.End || !bytes.Equal(append(first, second...), content) {
		t.Fatalf("%+v, %d bytes", b, len(first)+len(second))
	}

	os.Rename(hn.native("C/data.bin"), hn.native("C/old.bin"))
	os.WriteFile(hn.native("C/data.bin"), content, 0o644)
	if data, c := ask("p3", 100_000, 10, a.Part.File); len(data) != 0 || !strings.Contains(c.Error, "replaced") {
		t.Fatalf("another file under the name: %+v", c)
	}
}

func TestDownloadFolderAndMissingAreErrors(t *testing.T) {
	hn := newHarness(t)
	os.Mkdir(hn.native("C/dir"), 0o755)
	hn.jsonFrame(gateway.TypeFileDownload, map[string]any{"path": "/C:/dir", "requestId": "d1"})
	if r := hn.last(gateway.TypeFileOpResp); r["error"] != "that is a folder" {
		t.Fatalf("folder download = %v", r)
	}
	hn.jsonFrame(gateway.TypeFileDownload, map[string]any{"path": "/C:/missing", "requestId": "d2"})
	if r := hn.last(gateway.TypeFileOpResp); r["error"] != "path not found" || r["requestId"] != "d2" {
		t.Fatalf("missing download = %v", r)
	}
	hn.jsonFrame(gateway.TypeFileDownload, map[string]any{"path": "/Desktop", "requestId": "d3"})
	if r := hn.last(gateway.TypeFileOpResp); r["error"] == nil {
		t.Fatalf("root download = %v", r)
	}
}

// ─── FILE_OP ────────────────────────────────────────────────

func TestOpsCannotTouchRoots(t *testing.T) {
	hn := newHarness(t)
	for _, op := range []map[string]any{
		{"op": "rm", "path": "/Desktop", "recursive": true},
		{"op": "rm", "path": "/C:", "recursive": true},
		{"op": "rename", "path": "/Home", "newPath": "/Home2"},
		{"op": "mkdir", "path": "/C:"},
	} {
		op["requestId"] = "r"
		hn.jsonFrame(gateway.TypeFileOp, op)
		if r := hn.last(gateway.TypeFileOpResp); r["success"] != false {
			t.Errorf("%v succeeded", op)
		}
	}
	if _, err := os.Stat(hn.native("home/Desktop")); err != nil {
		t.Fatal("the Desktop folder was deleted")
	}
}

func TestMkdirRmRenameStat(t *testing.T) {
	hn := newHarness(t)
	ok := func(op map[string]any) map[string]any {
		t.Helper()
		op["requestId"] = "r"
		hn.jsonFrame(gateway.TypeFileOp, op)
		r := hn.last(gateway.TypeFileOpResp)
		if r["success"] != true {
			t.Fatalf("%v failed: %v", op, r["error"])
		}
		return r
	}

	ok(map[string]any{"op": "mkdir", "path": "/C:/a/b"})
	os.WriteFile(hn.native("C/a/b/f.txt"), []byte("12345"), 0o644)

	st := ok(map[string]any{"op": "stat", "path": "/C:/a/b/f.txt"})
	res := st["result"].(map[string]any)
	if res["size"].(float64) != 5 || res["isDir"] != false {
		t.Fatalf("stat = %v", res)
	}

	ok(map[string]any{"op": "rename", "path": "/C:/a/b/f.txt", "newPath": "/C:/a/g.txt"})
	if _, err := os.Stat(hn.native("C/a/g.txt")); err != nil {
		t.Fatal("rename did not move the file")
	}

	ok(map[string]any{"op": "rm", "path": "/C:/a", "recursive": true})
	if _, err := os.Stat(hn.native("C/a")); err == nil {
		t.Fatal("recursive rm left the folder")
	}

	hn.jsonFrame(gateway.TypeFileOp, map[string]any{"op": "rm", "path": "/C:/gone", "requestId": "r"})
	if r := hn.last(gateway.TypeFileOpResp); r["error"] != "path not found" {
		t.Fatalf("rm missing = %v", r)
	}
}

func TestRenameAcrossRootsAndChmodRefused(t *testing.T) {
	hn := newHarness(t)
	os.WriteFile(hn.native("home/Desktop/a.txt"), []byte("x"), 0o644)

	hn.jsonFrame(gateway.TypeFileOp, map[string]any{"op": "rename", "path": "/Desktop/a.txt", "newPath": "/C:/a.txt", "requestId": "r"})
	if r := hn.last(gateway.TypeFileOpResp); r["success"] != false {
		t.Fatalf("cross-root rename = %v", r)
	}
	hn.jsonFrame(gateway.TypeFileOp, map[string]any{"op": "chmod", "path": "/Desktop/a.txt", "mode": "755", "requestId": "r"})
	if r := hn.last(gateway.TypeFileOpResp); r["success"] != false || !strings.Contains(r["error"].(string), "not supported") {
		t.Fatalf("chmod = %v", r)
	}
}

func TestFramesOnUnknownChannelAreIgnored(t *testing.T) {
	hn := newHarness(t)
	hn.h.HandleFrame(&gateway.Frame{Type: gateway.TypeFileList, ChannelID: 999, Payload: []byte(`{"path":"/","requestId":"x"}`)})
	hn.mu.Lock()
	defer hn.mu.Unlock()
	if len(hn.sent) != 0 {
		t.Fatalf("handler answered an unopened channel: %d frames", len(hn.sent))
	}
}

// A record of what the handler reported to the status tray.
type activityLog struct {
	mu   sync.Mutex
	rows []string // "who|action|name"
}

func (a *activityLog) record(who, action, name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rows = append(a.rows, who+"|"+action+"|"+name)
}

func (a *activityLog) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.rows...)
}

// The tray is told when files are uploaded or deleted, with the acting user and the base name —
// never a listing, and never a native path.
func TestActivityIsReportedForUploadAndDelete(t *testing.T) {
	hn := newHarness(t)
	act := &activityLog{}
	hn.h.Activity = act.record

	hn.upload("req-a", "/Desktop/report.pdf", []byte("hello"), chunkSize)
	hn.jsonFrame(gateway.TypeFileOp, map[string]any{"op": "rm", "path": "/Desktop/report.pdf", "requestId": "req-rm"})
	// A listing must not be reported.
	hn.jsonFrame(gateway.TypeFileList, map[string]any{"path": "/Desktop", "requestId": "req-ls"})

	got := act.all()
	want := []string{"User One|upload|report.pdf", "User One|delete|report.pdf"}
	if len(got) != len(want) {
		t.Fatalf("activity = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("activity[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// A failed operation reports nothing: the tray must not claim a file moved when it did not.
func TestNoActivityWhenAnOperationFails(t *testing.T) {
	hn := newHarness(t)
	act := &activityLog{}
	hn.h.Activity = act.record
	hn.jsonFrame(gateway.TypeFileOp, map[string]any{"op": "rm", "path": "/Desktop/nope.txt", "requestId": "r"})
	if got := act.all(); len(got) != 0 {
		t.Errorf("activity for a failed delete = %v, want none", got)
	}
}
