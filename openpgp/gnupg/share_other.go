//go:build !windows

package gnupg

import (
	"context"
	"time"
)

// whileShared runs op once: open files are no obstacle here.
func whileShared(_ context.Context, _ time.Duration, op func() error) error { return op() }
