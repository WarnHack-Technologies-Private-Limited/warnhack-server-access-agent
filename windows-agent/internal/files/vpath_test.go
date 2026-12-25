package files

import (
	"errors"
	"testing"
)

func TestParseRoot(t *testing.T) {
	for _, p := range []string{"", "/", "//", "///"} {
		v, err := Parse(p)
		if err != nil || v.Kind != KindRoot {
			t.Errorf("Parse(%q) = %+v, %v; want root", p, v, err)
		}
	}
}

func TestParseDriveAndAlias(t *testing.T) {
	cases := []struct {
		in, canonical string
		kind          Kind
	}{
		{"/C:", "/C:", KindDrive},
		{"/c:/Users/admin", "/C:/Users/admin", KindDrive},
		{"/D:/data/report.pdf", "/D:/data/report.pdf", KindDrive},
		{"/Desktop", "/Desktop", KindAlias},
		{"/desktop/notes.txt", "/Desktop/notes.txt", KindAlias},
		{"/Downloads/a b c.zip", "/Downloads/a b c.zip", KindAlias},
		{"/Home/.ssh", "/Home/.ssh", KindAlias},
		{"/C:/Users//admin/", "/C:/Users/admin", KindDrive}, // empty segments ignored
		{"/C:/Привет/文件.txt", "/C:/Привет/文件.txt", KindDrive},
	}
	for _, c := range cases {
		v, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.in, err)
			continue
		}
		if v.Kind != c.kind || v.String() != c.canonical {
			t.Errorf("Parse(%q) = kind %v %q; want kind %v %q", c.in, v.Kind, v.String(), c.kind, c.canonical)
		}
	}
}

// Every one of these would let a browser-supplied path reach something it should not, or name
// a different file than the backend's folder-limit check saw.
func TestParseRefusesDangerousPaths(t *testing.T) {
	bad := []string{
		"C:/Windows",                 // not absolute
		"/C:/Users/me/../../Windows", // traversal, refused rather than cleaned
		"/C:/Users/me/..",
		"/C:/./Windows",
		`/C:/Users\..\Windows`,  // backslash smuggles separators
		"/C:/secret.txt:hidden", // alternate data stream
		"/C:/Users/CON",         // device
		"/C:/Users/nul.txt",     // device with extension
		"/C:/Users/COM1",        // device
		"/C:/Users/lpt9.log",    // device
		"/C:/Users/COM¹",        // superscript device
		"/C:/a.",                // trailing dot is stripped by Windows
		"/C:/a ",                // trailing space is stripped by Windows
		"/C:/a\x00b",            // NUL
		"/C:/tab\there",         // control character
		"/Z/x",                  // neither drive nor alias
		"/CC:/x",                // not a drive
		"/1:/x",                 // not a drive letter
		"/Windows/System32",     // unknown alias
		"/C:/a*b",               // wildcard
		"/C:/a?b",
		`/C:/a"b`,
		"/C:/a<b", "/C:/a>b", "/C:/a|b",
	}
	for _, p := range bad {
		if v, err := Parse(p); err == nil {
			t.Errorf("Parse(%q) = %q, want an error", p, v.String())
		} else if !errors.Is(err, ErrBadPath) {
			t.Errorf("Parse(%q) error %v does not wrap ErrBadPath", p, err)
		}
	}
}

func TestIsTopProtectsRoots(t *testing.T) {
	for _, p := range []string{"/", "/C:", "/Desktop", "/Home"} {
		v, _ := Parse(p)
		if !v.IsTop() {
			t.Errorf("%q should be top-level", p)
		}
	}
	for _, p := range []string{"/C:/Windows", "/Desktop/a.txt"} {
		v, _ := Parse(p)
		if v.IsTop() {
			t.Errorf("%q should not be top-level", p)
		}
	}
}

func TestJoinParentBase(t *testing.T) {
	root, _ := Parse("/")
	d, err := root.Join("D:")
	if err != nil || d.String() != "/D:" {
		t.Fatalf("root.Join(D:) = %q, %v", d.String(), err)
	}
	f, err := d.Join("data")
	if err != nil || f.String() != "/D:/data" || f.Base() != "data" {
		t.Fatalf("Join = %q base %q, %v", f.String(), f.Base(), err)
	}
	if f.Parent().String() != "/D:" || d.Parent().String() != "/" {
		t.Fatalf("Parent wrong: %q %q", f.Parent().String(), d.Parent().String())
	}
	if _, err := f.Join(".."); err == nil {
		t.Fatal("Join(..) accepted")
	}
	if _, err := f.Join(`a\b`); err == nil {
		t.Fatal(`Join(a\b) accepted`)
	}
}

func TestSameTop(t *testing.T) {
	a, _ := Parse("/C:/x")
	b, _ := Parse("/C:/y/z")
	c, _ := Parse("/D:/x")
	d, _ := Parse("/Desktop/x")
	if !a.SameTop(b) || a.SameTop(c) || a.SameTop(d) {
		t.Fatal("SameTop wrong")
	}
}

func TestNativeJoin(t *testing.T) {
	if got := NativeJoin(`C:\`, []string{"Users", "admin"}); got != `C:\Users\admin` {
		t.Errorf("got %q", got)
	}
	if got := NativeJoin(`C:\Users\admin\Desktop`, nil); got != `C:\Users\admin\Desktop` {
		t.Errorf("got %q", got)
	}
	if got := DriveRoot('d'); got != `D:\` {
		t.Errorf("got %q", got)
	}
}
