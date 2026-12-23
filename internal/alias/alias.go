// Package alias has the buffer helpers that the AEAD implementations share.
package alias

import "reflect"

// InexactOverlap reports whether x and y share memory without starting at the
// same place, which an in-place cipher cannot handle.
func InexactOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 || &x[0] == &y[0] {
		return false
	}
	return AnyOverlap(x, y)
}

// AnyOverlap reports whether x and y share memory. An AEAD's output must not
// share any with the additional data, which it may read after writing.
func AnyOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 {
		return false
	}
	// The address of the first element, not the slice: a slice put into
	// reflect.ValueOf is allocated on the heap, a pointer is not. The arrays
	// themselves must be on the heap, or a growing stack could move them between
	// the two reads; passing their address to reflect.ValueOf makes them escape.
	a, b := reflect.ValueOf(&x[0]).Pointer(), reflect.ValueOf(&y[0]).Pointer()
	return a < b+uintptr(len(y)) && b < a+uintptr(len(x))
}

// Grow extends in by n bytes, reusing its capacity when it can. It returns the
// whole slice and the n bytes that were added.
func Grow(in []byte, n int) (whole, added []byte) {
	if total := len(in) + n; cap(in) >= total {
		whole = in[:total]
	} else {
		whole = make([]byte, total)
		copy(whole, in)
	}
	return whole, whole[len(in):]
}
