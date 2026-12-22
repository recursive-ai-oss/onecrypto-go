//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || windows)

package lms

import (
	"os"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// openLocked refuses: without a file lock two processes could share a leaf.
func openLocked(string) (*os.File, error) {
	return nil, errs.New(errs.ErrUnsupported, "lms: no file locking on this system; supply a Store")
}

func syncDir(string) error { return nil }
