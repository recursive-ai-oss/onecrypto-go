//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package lms

import (
	"errors"
	"os"
	"syscall"
)

// openLocked opens path with an exclusive lock, which closing the file (or the
// death of the process) releases.
func openLocked(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err == nil {
		// The file may have been replaced while this waited for the lock.
		var opened, current os.FileInfo
		if opened, err = f.Stat(); err == nil {
			current, err = os.Stat(path)
		}
		if err == nil && !os.SameFile(opened, current) {
			err = errors.New("the state file was replaced")
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// syncDir makes a new directory entry durable.
func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
