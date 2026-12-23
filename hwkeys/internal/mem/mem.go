// Package mem holds what the foreign calls of this module need of memory and
// package ffi does not give: pinned buffers, and copies of foreign memory.
package mem

import (
	"runtime"
	"unsafe"

	"recursiveai.org/go/onecrypto/hwkeys/internal/ffi"
)

// Pins hands out pinned memory for foreign calls whose arguments point at
// memory that itself holds pointers, or that the callee keeps between calls.
// The zero value is ready to use. It is not safe for concurrent use.
type Pins struct {
	pinner runtime.Pinner
	bufs   [][]byte
}

// Alloc returns n zeroed bytes and their address, which stays valid and does
// not move until Free. The address is not 0, even when n is.
func (p *Pins) Alloc(n int) ([]byte, uintptr) {
	b := make([]byte, max(n, 1))
	p.pinner.Pin(&b[0])
	p.bufs = append(p.bufs, b)
	return b[:n], uintptr(unsafe.Pointer(&b[0]))
}

// Free wipes every buffer and unpins it. The addresses are dead afterwards.
func (p *Pins) Free() {
	for _, b := range p.bufs {
		clear(b)
	}
	p.bufs = nil
	p.pinner.Unpin()
}

// Read copies n bytes of foreign memory at p. It returns nil if p is 0 or n is
// not positive. Whether n bytes are there is the caller's knowledge.
//
// Not inlined: Go 1.26.8 fails to compile a caller that the copy is inlined
// into.
//
//go:noinline
func Read(p uintptr, n int) []byte {
	if p == 0 || n <= 0 {
		return nil
	}
	return append([]byte(nil), ffi.Bytes(p, n)...)
}
