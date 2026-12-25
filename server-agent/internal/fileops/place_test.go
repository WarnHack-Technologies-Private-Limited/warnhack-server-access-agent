package fileops

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path ...string) string {
	t.Helper()
	dir := filepath.Join(path...)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// swap puts a link to another place where a file or folder was.
func swap(t *testing.T, path, to string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(to, path); err != nil {
		t.Fatal(err)
	}
}

// Somebody with a shell could swap the target of a running upload for a link, and
// the last part then overwrote a file outside FILE_ALLOWED_DIRS as root.
func TestUploadDoesNotFollowALinkPutInItsWay(t *testing.T) {
	for _, what := range []string{"file", "folder"} {
		t.Run(what, func(t *testing.T) {
			base := t.TempDir()
			dir, outside := mkdir(t, base, "allowed", "sub"), mkdir(t, base, "outside")
			victim, target := filepath.Join(outside, "f"), filepath.Join(dir, "f")
			write(t, victim, "original")
			write(t, target, "x")
			withAllowedDirs(t, filepath.Join(base, "allowed"))
			h, acks := newAckHandler()

			h.HandleFileUpload(1, uploadChunk("r", 0, 8, target, "chan"))
			nextAck(t, acks)
			if what == "file" {
				swap(t, target, victim)
			} else {
				swap(t, dir, outside)
			}
			h.HandleFileUpload(1, uploadChunk("r", 4, 8, "", "ged!"))
			if a := nextAck(t, acks); a.Error == "" {
				t.Errorf("no error: %+v", a)
			}
			if b, _ := os.ReadFile(victim); string(b) != "original" {
				t.Fatalf("a file outside was changed: %q", b)
			}
		})
	}
}

// The same between the check of the path and any other operation.
func TestNoOperationFollowsALinkOut(t *testing.T) {
	ops := map[string]func(p place) error{
		"stat":       func(p place) error { _, err := p.stat(); return err },
		"read":       func(p place) error { _, err := p.open(os.O_RDONLY, 0); return err },
		"write":      func(p place) error { _, err := p.open(os.O_WRONLY|os.O_TRUNC, 0); return err },
		"list":       func(p place) error { _, err := p.sibling(".").readDir(); return err },
		"mkdir":      func(p place) error { return p.sibling("new").mkdirAll(0755) },
		"remove":     place.remove,
		"remove all": place.removeAll,
		"chmod":      func(p place) error { return p.chmod(0777) },
		"rename":     func(p place) error { return p.rename(p.sibling("moved")) },
		"upload":     func(p place) error { _, _, err := createSpool(p); return err },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			sub, outside := mkdir(t, base, "allowed", "sub"), mkdir(t, base, "outside")
			victim := filepath.Join(outside, "f")
			write(t, filepath.Join(sub, "f"), "inside")
			write(t, victim, "original")
			withAllowedDirs(t, filepath.Join(base, "allowed"))

			p, err := locate(filepath.Join(sub, "f"))
			if err != nil {
				t.Fatal(err)
			}
			defer p.close()
			swap(t, sub, outside)
			if err := op(p); err == nil {
				t.Error("worked through the link")
			}
			entries, _ := os.ReadDir(outside)
			info, err := os.Stat(victim)
			if err != nil || len(entries) != 1 || info.Mode().Perm() != 0644 || info.Size() != int64(len("original")) {
				t.Errorf("something outside was changed: %v %v %v", entries, info, err)
			}
		})
	}
}

// The allowed folder itself may lie in a place where others can replace it.
func TestAllowedFolderReplacedByALink(t *testing.T) {
	base := t.TempDir()
	allowed, outside := mkdir(t, base, "www"), mkdir(t, base, "outside")
	withAllowedDirs(t, allowed)
	swap(t, allowed, outside)
	if root, err := openBase(allowed); err == nil {
		root.Close()
		t.Fatal("opened a link instead of the folder")
	}
	h, sent := newCapturingHandler()
	h.HandleFileList(1, listRequest(t, allowed))
	if r := decodeListFrame(t, (*sent)[0]); r.Error == "" {
		t.Errorf("listed the folder the link points to: %+v", r)
	}
}

func TestOperationsInsideAllowedFolders(t *testing.T) {
	base := t.TempDir()
	one, two := mkdir(t, base, "one"), mkdir(t, base, "two")
	withAllowedDirs(t, one, two)
	at := func(path string) place {
		t.Helper()
		p, err := locate(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		t.Cleanup(p.close)
		return p
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	must(at(filepath.Join(one, "d")).mkdirAll(0755))
	write(t, filepath.Join(one, "d", "f"), "hello")
	must(at(filepath.Join(one, "d", "f")).chmod(0600))
	// Links that stay inside keep working, absolute ones too.
	must(os.Symlink(filepath.Join(one, "d"), filepath.Join(one, "link")))
	f, err := at(filepath.Join(one, "link", "f")).open(os.O_RDONLY, 0)
	must(err)
	f.Close()
	// From one allowed folder to another.
	must(at(filepath.Join(one, "d", "f")).rename(at(filepath.Join(two, "g"))))
	info, err := os.Stat(filepath.Join(two, "g"))
	must(err)
	if info.Mode().Perm() != 0600 {
		t.Errorf("mode %v", info.Mode())
	}

	h, sent := newCapturingHandler()
	h.HandleFileList(1, listRequest(t, two))
	r := decodeListFrame(t, (*sent)[0])
	if len(r.Entries) != 1 || r.Entries[0].Name != "g" || r.Entries[0].Size != 5 {
		t.Errorf("listing of an allowed folder: %+v", r)
	}

	must(at(filepath.Join(one, "d")).removeAll())
	if err := at(two).removeAll(); err == nil {
		t.Error("an allowed folder itself was removed")
	}

	hh, acks := newAckHandler()
	hh.HandleFileUpload(1, uploadChunk("n", 0, 3, filepath.Join(two, "new"), "abc"))
	if a := nextAck(t, acks); !a.Complete || a.Error != "" {
		t.Fatalf("%+v", a)
	}
	time.Sleep(10 * time.Millisecond)
	if b, _ := os.ReadFile(filepath.Join(two, "new")); string(b) != "abc" {
		t.Errorf("uploaded %q", b)
	}
}
