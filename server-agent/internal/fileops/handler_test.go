package fileops

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// withAllowedDirs sets the package-level allowlist for the duration of a test.
func withAllowedDirs(t *testing.T, dirs ...string) {
	t.Helper()
	prev := allowedBaseDirs
	allowedBaseDirs = dirs
	t.Cleanup(func() { allowedBaseDirs = prev })
}

// listResponse decodes a FILE_LIST_RESPONSE frame (9-byte header + JSON).
type listResponse struct {
	RequestID string      `json:"requestId"`
	Entries   []fileEntry `json:"entries"`
	Error     string      `json:"error"`
}

func decodeListFrame(t *testing.T, frame []byte) listResponse {
	t.Helper()
	if len(frame) < 9 {
		t.Fatalf("frame too short: %d bytes", len(frame))
	}
	if frame[0] != 0x11 {
		t.Fatalf("expected FILE_LIST_RESPONSE (0x11), got 0x%02x", frame[0])
	}
	var resp listResponse
	if err := json.Unmarshal(frame[9:], &resp); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	return resp
}

// newCapturingHandler returns a handler that records the frames it sends.
func newCapturingHandler() (*Handler, *[][]byte) {
	var sent [][]byte
	h := NewHandler(func(_ uint32, data []byte) error {
		cp := make([]byte, len(data))
		copy(cp, data)
		sent = append(sent, cp)
		return nil
	})
	return h, &sent
}

func listRequest(t *testing.T, path string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"path": path, "requestId": "req-1"})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return payload
}

// The reported bug: the file manager opens at "/", which the old hardcoded
// allowlist rejected, so every agent-mode session began with "access denied".
func TestHandleFileListRootIsListedWhenUnrestricted(t *testing.T) {
	withAllowedDirs(t) // no restriction — default behaviour

	h, sent := newCapturingHandler()
	h.HandleFileList(1, listRequest(t, "/"))

	if len(*sent) != 1 {
		t.Fatalf("expected 1 frame, got %d", len(*sent))
	}
	resp := decodeListFrame(t, (*sent)[0])
	if resp.Error != "" {
		t.Fatalf("expected no error listing /, got %q", resp.Error)
	}
	if len(resp.Entries) == 0 {
		t.Fatal("expected entries when listing /")
	}
	if resp.RequestID != "req-1" {
		t.Fatalf("requestId not echoed: %q", resp.RequestID)
	}
}

// An empty path means "/" too, and must not be rejected either.
func TestHandleFileListEmptyPathIsRoot(t *testing.T) {
	withAllowedDirs(t)

	h, sent := newCapturingHandler()
	h.HandleFileList(1, listRequest(t, ""))

	resp := decodeListFrame(t, (*sent)[0])
	if resp.Error != "" {
		t.Fatalf("expected no error for empty path, got %q", resp.Error)
	}
	if len(resp.Entries) == 0 {
		t.Fatal("expected entries for empty path")
	}
}

// With an allowlist configured, "/" is inside no root, so it must be served as
// a virtual listing of the roots instead of an error.
func TestHandleFileListRootReturnsVirtualRootsWhenRestricted(t *testing.T) {
	tmp := t.TempDir()
	withAllowedDirs(t, tmp)

	h, sent := newCapturingHandler()
	h.HandleFileList(1, listRequest(t, "/"))

	resp := decodeListFrame(t, (*sent)[0])
	if resp.Error != "" {
		t.Fatalf("expected no error for virtual root, got %q", resp.Error)
	}
	if len(resp.Entries) != 1 {
		t.Fatalf("expected 1 virtual entry, got %d", len(resp.Entries))
	}
	// The frontend navigates directly to entry names starting with "/".
	if resp.Entries[0].Name != tmp {
		t.Fatalf("expected absolute root name %q, got %q", tmp, resp.Entries[0].Name)
	}
	if !resp.Entries[0].IsDir {
		t.Fatal("virtual root entry must be a directory")
	}
}

func TestSanitizePathUnrestrictedAllowsAnyExistingPath(t *testing.T) {
	withAllowedDirs(t)

	for _, p := range []string{"/", "/tmp", os.TempDir()} {
		if _, err := sanitizePath(p); err != nil {
			t.Errorf("sanitizePath(%q) = %v, want nil", p, err)
		}
	}
}

func TestSanitizePathRestrictedDeniesOutsideRoots(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	withAllowedDirs(t, allowed)

	if _, err := sanitizePath(allowed); err != nil {
		t.Errorf("allowed root rejected: %v", err)
	}

	inside := filepath.Join(allowed, "child")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := sanitizePath(inside); err != nil {
		t.Errorf("path inside root rejected: %v", err)
	}

	if _, err := sanitizePath(outside); err == nil {
		t.Error("expected path outside roots to be denied")
	} else if got := pathErrMsg(err); got != "access denied" {
		t.Errorf("pathErrMsg = %q, want \"access denied\"", got)
	}
}

// A sibling directory sharing a name prefix must not be treated as inside.
func TestSanitizePathRestrictedRejectsPrefixSibling(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "data")
	sibling := filepath.Join(base, "data-backup")
	for _, d := range []string{root, sibling} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	withAllowedDirs(t, root)

	if _, err := sanitizePath(sibling); err == nil {
		t.Errorf("expected %q to be denied against root %q", sibling, root)
	}
}

// Symlinks must be resolved before the allowlist check, or a link inside an
// allowed root would grant access to anything it points at.
func TestSanitizePathRestrictedResolvesSymlinkEscape(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	withAllowedDirs(t, allowed)

	link := filepath.Join(allowed, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	if _, err := sanitizePath(link); err == nil {
		t.Error("expected symlink escape to be denied")
	}
}

// Upload and mkdir targets don't exist yet, so the parent is resolved instead.
func TestSanitizePathAllowsNonexistentTargetWithExistingParent(t *testing.T) {
	allowed := t.TempDir()
	withAllowedDirs(t, allowed)

	target := filepath.Join(allowed, "new-file.txt")
	got, err := sanitizePath(target)
	if err != nil {
		t.Fatalf("sanitizePath(%q) = %v, want nil", target, err)
	}
	if got != target {
		t.Errorf("sanitizePath = %q, want %q", got, target)
	}
}

// A path whose parent is missing is a bad path, not a policy rejection — the
// two used to be reported identically as "access denied".
func TestPathErrMsgDistinguishesMissingPathFromDenial(t *testing.T) {
	withAllowedDirs(t)

	_, err := sanitizePath("/nonexistent-parent-xyz/child/leaf")
	if err == nil {
		t.Fatal("expected error for unresolvable path")
	}
	if got := pathErrMsg(err); got != "path not found" {
		t.Errorf("pathErrMsg = %q, want \"path not found\"", got)
	}
}

func TestSplitDirsNormalisesInput(t *testing.T) {
	got := splitDirs("/home/:  /srv  ::/")
	want := []string{"/home", "/srv", "/"}
	if len(got) != len(want) {
		t.Fatalf("splitDirs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("splitDirs = %v, want %v", got, want)
		}
	}
}

// A root of "/" configured explicitly means unrestricted, not "only /".
func TestPathAllowedRootRootPermitsEverything(t *testing.T) {
	withAllowedDirs(t, "/")

	if !pathAllowed("/var/lib/anything") {
		t.Error("root allowlist of / must permit all paths")
	}
}
