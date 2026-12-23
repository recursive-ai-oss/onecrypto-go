package ffi

import (
	"runtime"
	"unsafe"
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
