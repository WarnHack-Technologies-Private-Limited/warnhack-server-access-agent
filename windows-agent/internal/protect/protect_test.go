package protect

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func agentFolder(t *testing.T) (parent, dir, exe string) {
	t.Helper()
	parent = filepath.Join(t.TempDir(), "WarnHack")
	dir = filepath.Join(parent, "rdp-agent")
	exe = filepath.Join(dir, "warnhack-windows-agent.exe")
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{exe, filepath.Join(dir, "agent.json"), filepath.Join(dir, "logs", "rdp-agent.log")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return parent, dir, exe
}

func TestFolder(t *testing.T) {
	parent, dir, exe := agentFolder(t)
	got, order := map[string]string{}, []string{}
	if err := folder(dir, exe, func(path, sddl string) error {
		got[path] = sddl
		order = append(order, path)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Written out, so that a change of the constants is noticed. Users (BU) may open the two
	// folders and run the program, and nothing else.
	want := map[string]string{
		parent:                           "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)",
		dir:                              "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)",
		exe:                              "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)",
		filepath.Join(dir, "agent.json"): "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
		filepath.Join(dir, "logs"):       "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
		filepath.Join(dir, "logs", "rdp-agent.log"): "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if order[0] != parent || order[1] != dir {
		t.Errorf("order = %v: the folders must be closed before what is in them", order)
	}
}

// What a local user could have left in the folder while it was open to them.
func TestForeignLinksAndDLLs(t *testing.T) {
	_, dir, exe := agentFolder(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skip("cannot create links here:", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "VERSION.dll"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := folder(dir, exe, func(path, _ string) error {
		if strings.HasPrefix(path, outside) || strings.Contains(path, "link") {
			t.Errorf("changed %s", path)
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "link") || !strings.Contains(err.Error(), "VERSION.dll") {
		t.Errorf("both must be reported: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "link")); !os.IsNotExist(err) {
		t.Error("the link is still there")
	}
	if _, err := os.Stat(filepath.Join(outside, "file")); err != nil {
		t.Error("removing the link touched what it points to:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "VERSION.dll")); !os.IsNotExist(err) {
		t.Error("the DLL can still be loaded")
	}
	if _, err := os.Stat(filepath.Join(dir, "VERSION.dll.blocked")); err != nil {
		t.Error("the DLL was not kept for inspection:", err)
	}
}

func TestALinkInPlaceOfTheFolderIsNotFollowed(t *testing.T) {
	parent, dir, exe := agentFolder(t)
	if err := os.Rename(dir, parent+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent+"-moved", dir); err != nil {
		t.Skip("cannot create links here:", err)
	}
	var touched []string
	if err := folder(dir, exe, func(path, _ string) error { touched = append(touched, path); return nil }); err == nil {
		t.Error("no error")
	}
	if !reflect.DeepEqual(touched, []string{parent}) {
		t.Errorf("touched %v", touched)
	}
}

func TestOneFailureDoesNotStopTheRest(t *testing.T) {
	_, dir, exe := agentFolder(t)
	n := 0
	err := folder(dir, exe, func(path, _ string) error {
		n++
		if path == dir {
			return errors.New("access denied")
		}
		return nil
	})
	if err == nil || n != 6 {
		t.Errorf("err = %v after %d of 6 paths", err, n)
	}
}
