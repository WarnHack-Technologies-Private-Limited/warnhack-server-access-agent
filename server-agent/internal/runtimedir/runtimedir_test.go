package runtimedir

import (
	"os"
	"path/filepath"
	"testing"
)

func setup(t *testing.T) string {
	t.Helper()
	old := standard
	standard, current = filepath.Join(t.TempDir(), "run"), ""
	t.Cleanup(func() { standard, current = old, "" })
	t.Setenv("TMPDIR", t.TempDir())
	return standard
}

func TestStandardFolder(t *testing.T) {
	want := setup(t)
	got, err := Path()
	if err != nil || got != want {
		t.Fatalf("%q, %v", got, err)
	}
	if info, _ := os.Stat(got); info.Mode().Perm() != 0711 {
		t.Errorf("mode %v", info.Mode())
	}
	// Gone in the meantime.
	if err := os.Remove(got); err != nil {
		t.Fatal(err)
	}
	if again, err := Path(); err != nil || again != want {
		t.Errorf("%q, %v", again, err)
	}
}

// Somebody else was there first.
func TestFolderOfOthersIsNotUsed(t *testing.T) {
	for name, prepare := range map[string]func(dir string) error{
		"open for all": func(dir string) error { _ = os.Mkdir(dir, 0777); return os.Chmod(dir, 0777) },
		"link":         func(dir string) error { return os.Symlink(os.Getenv("TMPDIR"), dir) },
		"file":         func(dir string) error { return os.WriteFile(dir, nil, 0600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := setup(t)
			if err := prepare(dir); err != nil {
				t.Fatal(err)
			}
			got, err := Path()
			if err != nil || got == dir || filepath.Dir(got) != os.Getenv("TMPDIR") {
				t.Fatalf("%q, %v", got, err)
			}
			if same, _ := Path(); same != got {
				t.Errorf("another folder every time: %q, %q", got, same)
			}
		})
	}
}

func TestCleanRemovesOnlyOwnFiles(t *testing.T) {
	setup(t)
	dir, err := Path()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{Prefix + "rc-1.sh", "other"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	Clean()
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "other" {
		t.Errorf("left: %v", entries)
	}
}

func TestCleanKeepsWhatOpenTerminalsUse(t *testing.T) {
	old := standard
	standard = t.TempDir()
	defer func() { standard = old }()
	_ = os.Chmod(standard, 0711)
	used, stale := filepath.Join(standard, Prefix+"cmd-1.pipe"), filepath.Join(standard, Prefix+"cmd-2.pipe")
	for _, f := range []string{used, stale} {
		if err := os.WriteFile(f, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	Clean("", used)
	if _, err := os.Stat(used); err != nil {
		t.Error("removed a file that is in use")
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("left a stale file")
	}
}
