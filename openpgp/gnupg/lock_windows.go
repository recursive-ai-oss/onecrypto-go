package gnupg

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// LockFile and UnlockFile take integers only, so that calling them needs no
// pointers.
var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	procLockFile   = kernel32.NewProc("LockFile")
	procUnlockFile = kernel32.NewProc("UnlockFile")
)

const errLockViolation = syscall.Errno(33)

// lockFile takes the exclusive lock of a certificate directory with LockFile,
// as the specification says for Windows. It names no range, so the lock covers
// every offset and meets any range another program locks. The system releases
// it when the process ends.
func lockFile(ctx context.Context, path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	const all = uintptr(^uint32(0))
	for {
		// The arguments are the handle, the offset and the length, each of
		// the last two in halves. It fails at once when the lock is held.
		ok, _, err := procLockFile.Call(f.Fd(), 0, 0, all, all)
		if ok != 0 {
			return func() {
				// Closing releases it too, but not necessarily at once.
				procUnlockFile.Call(f.Fd(), 0, 0, all, all)
				f.Close()
			}, nil
		}
		if !errors.Is(err, errLockViolation) {
			f.Close()
			return nil, &os.PathError{Op: "lock", Path: path, Err: err}
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}
