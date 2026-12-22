package lms

import (
	"os"
	"syscall"
	"time"
)

// openLocked opens path without sharing, so that no other handle can exist
// until the file is closed.
func openLocked(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	const sharingViolation = syscall.Errno(32)
	for deadline := time.Now().Add(30 * time.Second); ; {
		h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
			syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			return os.NewFile(uintptr(h), path), nil
		}
		if err != sharingViolation || time.Now().After(deadline) {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		time.Sleep(time.Millisecond)
	}
}

// syncDir does nothing: Windows offers no way to flush a directory here.
func syncDir(string) error { return nil }
