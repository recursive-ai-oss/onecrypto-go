package gnupg

import (
	"context"
	"errors"
	"syscall"
	"time"
)

// whileShared runs op again while it fails because another handle is on the
// file. Windows does not replace a file that is open, nor always open one that
// is being replaced, and readers of the directory take no lock. It gives up
// after wait, since a lasting refusal of access looks the same.
func whileShared(ctx context.Context, wait time.Duration, op func() error) error {
	const errSharingViolation = syscall.Errno(32)
	deadline := time.Now().Add(wait)
	for {
		err := op()
		if !errors.Is(err, syscall.ERROR_ACCESS_DENIED) && !errors.Is(err, errSharingViolation) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}
