//go:build !((linux && !android && (amd64 || arm64)) || (windows && (amd64 || arm64)) || (darwin && arm64 && !ios))

package ffi

// Available reports whether this platform can call C functions.
const Available = false

// MaxArgs is the largest number of integer-class arguments Call accepts.
const MaxArgs = 22

// Open always fails on this platform.
func Open(names ...string) (uintptr, error) { return 0, ErrUnsupported }

// Sym always fails on this platform.
func Sym(lib uintptr, name string) (uintptr, error) { return 0, ErrUnsupported }

// Call cannot be reached on this platform: nothing can be opened.
func Call(fn uintptr, args ...uintptr) uintptr { panic("ffi: unsupported platform") }

// Read returns nil on this platform.
func Read(p uintptr, n int) []byte { return nil }

// GoString returns "" on this platform.
func GoString(p uintptr, max int) string { return "" }
