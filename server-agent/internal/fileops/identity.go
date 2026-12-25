package fileops

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// identity is the system user file operations run as.
type identity struct {
	uid, gid int
	groups   []uint32
	home     string
}

// identityTTL is how soon a changed group membership is noticed.
const identityTTL = time.Minute

// account looks up a user now and then.
type account struct {
	name string

	mu sync.Mutex
	id *identity
	at time.Time
}

func (a *account) identity() (*identity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.id != nil && time.Since(a.at) < identityTTL {
		return a.id, nil
	}
	id, err := lookup(a.name)
	if err != nil {
		return nil, err
	}
	a.id, a.at = id, time.Now()
	return id, nil
}

func lookup(name string) (*identity, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return lookupWithID(name)
	}
	groups, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	return newIdentity(u.Uid, u.Gid, groups, u.HomeDir)
}

// lookupWithID asks the system's own tools. Without cgo, Go reads /etc/passwd
// only and does not know users from a directory service.
func lookupWithID(name string) (*identity, error) {
	ask := func(arg string) string {
		out, _ := exec.Command("id", arg, "--", name).Output()
		return strings.TrimSpace(string(out))
	}
	uid := ask("-u")
	if uid == "" {
		return nil, fmt.Errorf("unknown user %q", name)
	}
	home := "/"
	if out, err := exec.Command("getent", "passwd", uid).Output(); err == nil {
		if f := strings.Split(strings.TrimSpace(string(out)), ":"); len(f) >= 6 {
			home = f[5]
		}
	}
	return newIdentity(uid, ask("-g"), strings.Fields(ask("-G")), home)
}

func newIdentity(uid, gid string, groups []string, home string) (*identity, error) {
	id := &identity{home: home}
	var err error
	if id.uid, err = strconv.Atoi(uid); err != nil {
		return nil, err
	}
	if id.gid, err = strconv.Atoi(gid); err != nil {
		return nil, err
	}
	for _, g := range groups {
		n, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return nil, err
		}
		id.groups = append(id.groups, uint32(n))
	}
	return id, nil
}

// run calls fn with the file rights of the user, as an SFTP server would.
//
// On Linux these rights belong to a thread. This one is never handed back to the
// Go runtime: it ends together with the goroutine, so its identity cannot leak
// into other work, and root's identity cannot leak into fn.
func (id *identity) run(fn func()) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		err := id.assume()
		if err == nil {
			fn()
		}
		done <- err
	}()
	return <-done
}

// assume changes the calling thread only, unlike syscall.Setgroups and Setuid.
// Leaving uid 0 also takes away root's capabilities over files.
func (id *identity) assume() error {
	var first unsafe.Pointer
	if len(id.groups) > 0 {
		first = unsafe.Pointer(&id.groups[0])
	}
	if _, _, errno := unix.RawSyscall(sysSetgroups, uintptr(len(id.groups)), uintptr(first), 0); errno != 0 {
		return fmt.Errorf("setgroups: %w", errno)
	}
	// These two report no errors. Asking for an invalid ID returns the present one.
	_, _ = unix.SetfsgidRetGid(id.gid)
	_, _ = unix.SetfsuidRetUid(id.uid)
	gid, _ := unix.SetfsgidRetGid(-1)
	uid, _ := unix.SetfsuidRetUid(-1)
	if gid != id.gid || uid != id.uid {
		return fmt.Errorf("could not take on the rights of uid %d, gid %d", id.uid, id.gid)
	}
	return nil
}

func procPath(f *os.File) string { return "/proc/self/fd/" + strconv.Itoa(int(f.Fd())) }
