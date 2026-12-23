//go:build linux && !android && (amd64 || arm64) && !cgo

package ffi

import _ "unsafe" // for go:linkname

// Without the cgo tool the program has no runtime/cgo, so this package plays
// its part: the runtime must believe threads come from the C library, which
// makes it leave the thread pointer set up by the dynamic loader alone and
// start every new thread through the hooks defined in hooks_linux_*.s.
//
// runtime/cgo/iscgo.go sets runtime.iscgo (runtime/cgo.go: declared with a
// linkname so that external packages may set it) and runtime/cgo/callbacks.go
// sets runtime.set_crosscall2 (runtime.main calls it under iscgo and throws if
// it is nil, runtime/proc.go). Both are plain data the runtime reads before any
// package initializer runs, so the static initializers below are in place in
// time.
//
//go:linkname ffiIsCgo runtime.iscgo
var ffiIsCgo = true

//go:linkname ffiSetCrosscall2 runtime.set_crosscall2
var ffiSetCrosscall2 = func() {}
