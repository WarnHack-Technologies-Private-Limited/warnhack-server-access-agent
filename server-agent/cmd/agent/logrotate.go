package main

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"syscall"
	"time"
)

const (
	maxLogSize       = 10 << 20
	logCheckInterval = 5 * time.Minute
)

// rotateLogLoop keeps the agent's log bounded. systemd appends our output to a
// file and never rotates it, and doing it here also covers servers that were
// installed before a logrotate rule could have been shipped with the installer.
func rotateLogLoop(path string) {
	for {
		if rotated, err := rotateLog(path, os.Stdout, maxLogSize); err != nil {
			slog.Warn("Log rotation failed", "path", path, "error", err)
		} else if rotated {
			slog.Info("Log rotated", "path", path, "previous", path+".1")
		}
		time.Sleep(logCheckInterval)
	}
}

// rotateLog moves the content of path to path.1 once it exceeds limit. It copies
// and truncates because systemd holds the file open; systemd opens it in append
// mode, so writing goes on at the new end. Only the file that out really writes
// to is touched.
func rotateLog(path string, out *os.File, limit int64) (bool, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= limit {
		return false, nil
	}
	if outInfo, err := out.Stat(); err != nil || !os.SameFile(info, outInfo) {
		return false, nil
	}

	src, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer src.Close()
	// Keep the newest part of a log that grew for months.
	if _, err := src.Seek(-limit, io.SeekEnd); err != nil {
		return false, err
	}
	dst, err := os.OpenFile(path+".1", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return false, err
	}
	_, err = io.Copy(dst, src)
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		// Free the space rather than keep the history: a log that cannot be
		// rotated would go on growing on a disk that is already full.
		slog.Warn("No space to keep the previous log", "error", err)
		os.Remove(path + ".1")
		err = nil
	}
	if err != nil {
		return false, err
	}
	return true, os.Truncate(path, 0)
}
