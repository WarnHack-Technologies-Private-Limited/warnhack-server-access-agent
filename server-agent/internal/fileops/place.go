package fileops

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// place is a file or folder a request may touch.
//
// SECURITY: with FILE_ALLOWED_DIRS, checking a path and then using it by name is
// not enough. Whoever has a shell can put a link in its way in between, during a
// long upload without any hurry. So the allowed folder is opened, and everything
// happens relative to it through os.Root, which does not follow links out of it.
type place struct {
	root *os.Root // nil when nothing is restricted
	base string
	name string // relative to root, or the absolute path
}

// locate finds the place for a path from a request. Close it after use.
func locate(p string) (place, error) {
	resolved, err := sanitizePath(p)
	if err != nil {
		return place{}, err
	}
	base, restricted := allowedBase(resolved)
	if !restricted {
		return place{name: resolved}, nil
	}
	root, err := openBase(base)
	if err != nil {
		return place{}, errPathUnresolvable
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(resolved, base), "/")
	if rel == "" {
		rel = "."
	}
	return place{root: root, base: base, name: rel}, nil
}

// openBase opens an allowed folder, but not through a link: the setting names a
// folder, and somebody else may be able to replace it.
func openBase(base string) (*os.Root, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.Trim(base, "/"), "/") {
		if part == "" { // the base is "/"
			break
		}
		next, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	dir := os.NewFile(uintptr(fd), base)
	defer dir.Close()
	return os.OpenRoot(procPath(dir))
}

func (p place) close() {
	if p.root != nil {
		p.root.Close()
	}
}

// path is the absolute path, for messages.
func (p place) path() string {
	if p.root == nil {
		return p.name
	}
	return filepath.Join(p.base, p.name)
}

// sibling is another name in the same folder.
func (p place) sibling(name string) place {
	p.name = filepath.Join(filepath.Dir(p.name), name)
	return p
}

func (p place) stat() (fs.FileInfo, error) {
	if p.root == nil {
		return os.Stat(p.name)
	}
	return p.root.Stat(p.name)
}

func (p place) open(flag int, perm fs.FileMode) (*os.File, error) {
	if p.root == nil {
		return os.OpenFile(p.name, flag, perm)
	}
	return p.root.OpenFile(p.name, flag, perm)
}

func (p place) readDir() ([]fs.DirEntry, error) {
	if p.root == nil {
		return os.ReadDir(p.name)
	}
	dir, err := p.root.Open(p.name)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, err
}

func (p place) mkdirAll(perm fs.FileMode) error {
	if p.root == nil {
		return os.MkdirAll(p.name, perm)
	}
	return p.root.MkdirAll(p.name, perm)
}

func (p place) mkdirParent(perm fs.FileMode) error {
	p.name = filepath.Dir(p.name)
	return p.mkdirAll(perm)
}

func (p place) remove() error {
	if p.root == nil {
		return os.Remove(p.name)
	}
	return p.root.Remove(p.name)
}

func (p place) removeAll() error {
	if p.root == nil {
		return os.RemoveAll(p.name)
	}
	return p.root.RemoveAll(p.name)
}

func (p place) chmod(mode fs.FileMode) error {
	if p.root == nil {
		return os.Chmod(p.name, mode)
	}
	return p.root.Chmod(p.name, mode)
}

// rename moves p to another place, which may be in another allowed folder.
func (p place) rename(to place) error {
	if p.root == nil || to.root == nil {
		return os.Rename(p.name, to.name)
	}
	if p.name == "." || to.name == "." {
		return errors.New("an allowed folder cannot be renamed")
	}
	from, err := p.root.Open(filepath.Dir(p.name))
	if err != nil {
		return err
	}
	defer from.Close()
	into, err := to.root.Open(filepath.Dir(to.name))
	if err != nil {
		return err
	}
	defer into.Close()
	// Neither name is followed if it is a link.
	if err := unix.Renameat(int(from.Fd()), filepath.Base(p.name), int(into.Fd()), filepath.Base(to.name)); err != nil {
		return &os.LinkError{Op: "rename", Old: p.path(), New: to.path(), Err: err}
	}
	return nil
}
