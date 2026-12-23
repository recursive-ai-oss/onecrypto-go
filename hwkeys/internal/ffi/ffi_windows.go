//go:build windows && (amd64 || arm64)

package ffi

import (
	"errors"
	"syscall"
)

// Available reports whether this platform can call C functions.
const Available = true

func callRaw(fn uintptr, args []uintptr) uintptr {
	r, _, _ := syscall.SyscallN(fn, args...)
	return r
}

// Open loads the first of names that LoadLibrary accepts.
func Open(names ...string) (uintptr, error) {
	var last error = errors.New("ffi: no library names given")
	for _, n := range names {
		h, err := syscall.LoadLibrary(n)
		if err == nil {
			return uintptr(h), nil
		}
		last = err
	}
	return 0, last
}

// Sym returns the address of an exported symbol of a library from Open.
func Sym(lib uintptr, name string) (uintptr, error) {
	p, err := syscall.GetProcAddress(syscall.Handle(lib), name)
	if err != nil {
		return 0, err
	}
	return p, nil
}
