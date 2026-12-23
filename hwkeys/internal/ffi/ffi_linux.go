//go:build linux && !android && (amd64 || arm64)

package ffi

import (
	"errors"
	"runtime"
	"unsafe"
)

// The C library is linked dynamically so that dlopen exists. Symbols are
// imported by the linker's dynamic-import directive; assembly reaches them by
// name through thunks (the linker cannot put an imported address in data).
// libdl and libpthread are separate files before glibc 2.34 and empty stubs
// afterwards, so naming them keeps older systems working.
//
//go:cgo_import_dynamic hwffi_dlopen dlopen "libdl.so.2"
//go:cgo_import_dynamic hwffi_dlsym dlsym "libdl.so.2"
//go:cgo_import_dynamic hwffi_dlerror dlerror "libdl.so.2"
//go:cgo_import_dynamic hwffi_pthread_create pthread_create "libpthread.so.0"
//go:cgo_import_dynamic hwffi_pthread_attr_init pthread_attr_init "libpthread.so.0"
//go:cgo_import_dynamic hwffi_pthread_attr_getstacksize pthread_attr_getstacksize "libpthread.so.0"
//go:cgo_import_dynamic hwffi_pthread_attr_setdetachstate pthread_attr_setdetachstate "libpthread.so.0"
//go:cgo_import_dynamic hwffi_pthread_sigmask pthread_sigmask "libpthread.so.0"
//go:cgo_import_dynamic hwffi_write write "libc.so.6"
//go:cgo_import_dynamic hwffi_abort abort "libc.so.6"
//go:cgo_import_dynamic hwffi_clearenv clearenv "libc.so.6"
//go:cgo_import_dynamic hwffi_malloc malloc "libc.so.6"
//go:cgo_import_dynamic hwffi_free free "libc.so.6"
//go:cgo_import_dynamic hwffi_setenv setenv "libc.so.6"
//go:cgo_import_dynamic hwffi_unsetenv unsetenv "libc.so.6"
//go:cgo_import_dynamic _ _ "libdl.so.2"
//go:cgo_import_dynamic _ _ "libpthread.so.0"
//go:cgo_import_dynamic _ _ "libc.so.6"

// Available reports whether this platform can call C functions.
const Available = true

// runtime.cgocall runs fn(arg) on the thread's system stack as a C-ABI call
// while the goroutine counts as being in a system call (runtime/cgocall.go:
// cgocall, marked as a linkname target for external users; it throws unless the
// runtime believes cgo is present, see hooks_linux.go). The pointer
// arguments are uintptr: the frame is a local that cannot move meanwhile (see
// RUNTIME.md F15 and F16).
//
//go:linkname ffiCgocall runtime.cgocall
func ffiCgocall(fn, arg uintptr) int32

func ffiTrampAddr() uintptr
func ffiDlopenAddr() uintptr
func ffiDlsymAddr() uintptr
func ffiDlerrorAddr() uintptr

// ffiFrame is the argument block of the assembly trampoline; offsets are
// fixed in the assembly files.
type ffiFrame struct {
	fn     uintptr
	nstack uintptr
	ret    uintptr
	ints   [8]uintptr
	stack  [MaxArgs]uintptr
}

// callRaw fills the frame and enters the trampoline through runtime.cgocall
// (RUNTIME.md F15). The frame is a local: cgocall and the code between are
// nosplit and a goroutine in a cgo call is never shrunk (F16), so it cannot
// move meanwhile. Pointers inside args were kept on the heap by Call.
func callRaw(fn uintptr, args []uintptr) uintptr {
	var f ffiFrame
	f.fn = fn
	n := copy(f.ints[:ffiNReg], args)
	if len(args) > n {
		f.nstack = uintptr(copy(f.stack[:], args[n:]))
	}
	tramp := ffiTrampAddr() // no call may sit between taking &f and the cgocall
	ffiCgocall(tramp, uintptr(unsafe.Pointer(&f)))
	r := f.ret
	runtime.KeepAlive(&f)
	return r
}

// Open loads the first of names that dlopen accepts (RTLD_NOW, local).
func Open(names ...string) (uintptr, error) {
	var last string
	for _, n := range names {
		const rtldNow = 2
		h := Call(ffiDlopenAddr(), uintptr(unsafe.Pointer(CString(n))), rtldNow)
		if h != 0 {
			return h, nil
		}
		last = GoString(Call(ffiDlerrorAddr()), 512)
	}
	if last == "" {
		last = "no library names given"
	}
	return 0, errors.New("ffi: " + last)
}

// Sym returns the address of a symbol of a library from Open.
func Sym(lib uintptr, name string) (uintptr, error) {
	p := Call(ffiDlsymAddr(), lib, uintptr(unsafe.Pointer(CString(name))))
	if p == 0 {
		return 0, errors.New("ffi: symbol not found: " + name)
	}
	return p, nil
}
