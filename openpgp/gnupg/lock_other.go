//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || windows)

package gnupg

import "context"

// lockFile refuses: writing to a certificate directory needs a lock that other
// programs honour, which is only implemented for Unix systems with flock(2) and
// for Windows. Reading works.
func lockFile(context.Context, string) (func(), error) {
	return nil, unsupported("writing a certificate directory on this system")
}
