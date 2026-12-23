//go:build linux && !android && (amd64 || arm64) && cgo

package ffi

// With cgo enabled the standard library's runtime/cgo is linked into every
// test binary that uses the race detector and into programs that use net, and
// it defines the runtime hooks itself; defining them again would fail to link.
// This file makes sure it is linked in that configuration (a program built with
// CGO_ENABLED=1 that otherwise has no cgo code would have no hooks at all) and
// leaves the hooks to it. Calls still go through runtime.cgocall to the
// dynamically imported C library functions.
import _ "runtime/cgo"
