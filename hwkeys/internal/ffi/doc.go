// Package ffi calls C-ABI functions in system shared libraries without cgo. It
// is the only package of this module that uses unsafe.
//
// On Linux (amd64, arm64) the program is linked dynamically against the C
// library, the Go runtime is told that threads are made by the C library (so
// that thread-local storage of C code on every Go thread is valid), libraries
// are loaded with dlopen and calls go through a small assembly trampoline that
// runs on the thread's system stack. On darwin/arm64 the runtime already
// starts its threads with libSystem, and calls go through its own libc call
// path. On Windows the standard library's system-call support does the work.
// Elsewhere, iOS and Android included (Android builds also match the linux tag, and the
// hooks would change how a phone app starts its threads), every function reports
// [ErrUnsupported].
//
// The runtime facts the Linux and darwin mechanisms rely on are in RUNTIME.md.
// Check them for each new Go release.
//
// Nothing here lets C call into Go. Memory handed to a call is either a
// uintptr(unsafe.Pointer(p)) conversion written in the argument list of [Call],
// or is pinned by the caller (runtime.Pinner).
package ffi

import "errors"

// ErrUnsupported is returned where the platform has no call mechanism.
var ErrUnsupported = errors.New("ffi: unsupported platform")
