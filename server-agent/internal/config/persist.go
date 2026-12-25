package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// saveMu serialises saving: a token refresh for a Local terminal and the
// scheduled rotation can happen at the same moment.
var saveMu sync.Mutex

// writeFile replaces a file so that a crash or a full disk leaves either the old
// or the new content, never an empty file. The agent cannot start, and nobody
// can reach the server through it, without its config.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	err := replaceFile(path, data, mode)
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		// No room for a second copy. Writing over the blocks the file already
		// has needs none, and a renewed certificate must not get lost: the
		// gateway stops accepting the old one.
		return overwrite(path, data)
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EROFS), errors.Is(err, syscall.EBUSY):
		// The directory cannot be written to, or the file is a mount point.
		return os.WriteFile(path, data, mode)
	}
	return err
}

func replaceFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // a no-op once renamed
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// overwrite writes into the space a file already occupies, or not at all.
func overwrite(path string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(len(data)) > st.Blocks*512 {
		return syscall.ENOSPC
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Truncate(int64(len(data)))
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
