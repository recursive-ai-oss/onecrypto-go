//go:build !unix

package gnupg

import "context"

// lockFile refuses: writing to a certificate directory needs a lock that other
// programs honour, which is only implemented for Unix systems. Reading works.
func lockFile(context.Context, string) (func(), error) {
	return nil, unsupported("writing a certificate directory on this system")
}
