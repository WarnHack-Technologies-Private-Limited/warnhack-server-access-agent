package fileops

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const inNamespace = "WARNHACK_TEST_NAMESPACE"

// asRoot runs body as uid 0 with a second user to change to, and an empty /mnt.
// Without root the test runs again in a user namespace, or is skipped where the
// system does not allow one.
func asRoot(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	if os.Getenv(inNamespace) != "" {
		if err := syscall.Mount("tmpfs", "/mnt", "tmpfs", 0, "mode=755"); err != nil {
			t.Skipf("cannot mount: %v", err)
		}
		body(t)
		return
	}
	cmd := exec.Command("unshare", "--user", "--mount", "--map-root-user", "--map-auto",
		os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), inNamespace+"=1")
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), "=== RUN") {
		t.Skipf("no user namespace with several users here: %v %s", err, out)
	}
	t.Logf("%s", out)
	if err != nil {
		t.Fail()
	}
	if strings.Contains(string(out), "--- SKIP") {
		t.Skip("skipped inside the namespace")
	}
}

// With RUN_AS_USER the file manager went on working as root, which made that
// setting worthless: whoever may write any file as root has root.
func TestRunAsUserAppliesToFiles(t *testing.T) {
	asRoot(t, func(t *testing.T) {
		withAllowedDirs(t)
		const user, uid = "daemon", 1
		secret, own := "/mnt/secret", "/mnt/own"
		write(t, secret, "root only")
		if err := os.Chmod(secret, 0600); err != nil {
			t.Fatal(err)
		}
		mkdir(t, own)
		if err := os.Chown(own, uid, uid); err != nil {
			t.Fatal(err)
		}

		h, sent := newCapturingHandler()
		h.RunAs(user)
		h.HandleFileDownload(1, listRequest(t, secret))
		if f := string((*sent)[0]); !strings.Contains(f, "access denied") {
			t.Errorf("reading a file of root: %q", f)
		}
		*sent = nil
		h.HandleFileOp(1, []byte(`{"op":"mkdir","path":"/mnt/new","requestId":"m"}`))
		if _, err := os.Stat("/mnt/new"); err == nil {
			t.Error("made a folder where only root may")
		}

		up, acks := newAckHandler()
		up.RunAs(user)
		up.HandleFileUpload(1, uploadChunk("a", 0, 3, secret, "abc"))
		if a := nextAck(t, acks); a.Error == "" {
			t.Error("overwrote a file of root")
		}
		up.HandleFileUpload(1, uploadChunk("b", 0, 3, filepath.Join(own, "f"), "abc"))
		if a := nextAck(t, acks); !a.Complete || a.Error != "" {
			t.Fatalf("upload to an own folder: %+v", a)
		}
		info, err := os.Stat(filepath.Join(own, "f"))
		if err != nil {
			t.Fatal(err)
		}
		if st := info.Sys().(*syscall.Stat_t); st.Uid != uid || st.Gid != uid {
			t.Errorf("the new file belongs to %d:%d", st.Uid, st.Gid)
		}

		// The rest of the agent is root as before.
		for range 50 {
			done := make(chan int)
			go func() { uid, _ := unix.SetfsuidRetUid(-1); done <- uid }()
			if got := <-done; got != 0 {
				t.Fatalf("a thread of the agent was left with uid %d", got)
			}
		}
	})
}

func TestUnknownRunAsUserTouchesNothing(t *testing.T) {
	withAllowedDirs(t)
	file := filepath.Join(t.TempDir(), "f")
	write(t, file, "x")
	h, sent := newCapturingHandler()
	h.RunAs("no-such-user-here")
	h.HandleFileOp(1, []byte(`{"op":"rm","path":"`+file+`","requestId":"r"}`))
	if _, err := os.Stat(file); err != nil {
		t.Error("the file is gone")
	}
	if len(*sent) != 1 || !strings.Contains(string((*sent)[0]), "RUN_AS_USER") {
		t.Errorf("answer: %q", *sent)
	}
}
