//go:build (linux && !android && (amd64 || arm64)) || (windows && (amd64 || arm64)) || (darwin && arm64 && !ios)

package ffi

import (
	"runtime"
	"unsafe"
)

// MaxArgs is the largest number of integer-class arguments Call accepts.
const MaxArgs = 22

// CString returns NUL-terminated Go memory holding s. The result is only valid
// as an argument for the duration of the call it is passed to.
func CString(s string) *byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return &b[0]
}

// GoString copies the NUL-terminated string at p (0 gives ""). It reads at most
// max bytes so a missing terminator in foreign memory cannot run away.
func GoString(p uintptr, max int) string {
	if p == 0 {
		return ""
	}
	n := 0
	for n < max && *(*byte)(unsafe.Add(Ptr(p), n)) != 0 {
		n++
	}
	return string(unsafe.Slice((*byte)(Ptr(p)), n))
}

// Call calls the C function at fn with integer or pointer arguments (up to
// MaxArgs) and returns the integer result register. A result narrower than a
// register leaves its upper bits undefined. It panics only on programmer
// error: a zero fn or too many arguments.
//
// A Go pointer is passed as uintptr(unsafe.Pointer(p)) written directly in the
// argument list of the call: the directive below (cmd/compile documents it for
// low-level system call code) then keeps the pointee on the heap, which does
// not move, for the duration of the call.
//
//go:uintptrescapes
func Call(fn uintptr, args ...uintptr) uintptr {
	if fn == 0 {
		panic("ffi: call of nil function")
	}
	if len(args) > MaxArgs {
		panic("ffi: too many arguments")
	}
	r := callRaw(fn, args)
	runtime.KeepAlive(args)
	return r
}
