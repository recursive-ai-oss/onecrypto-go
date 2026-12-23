package ffi

import "unsafe"

// Ptr converts an address of foreign memory, held as uintptr, to a pointer.
func Ptr(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

// Bytes is the n bytes of foreign memory at p, as a view and not a copy: it is
// valid as long as that memory is. It returns nil if p is 0 or n is not
// positive. Whether n bytes are there is the caller's knowledge.
func Bytes(p uintptr, n int) []byte {
	if p == 0 || n <= 0 {
		return nil
	}
	return unsafe.Slice((*byte)(Ptr(p)), n)
}
