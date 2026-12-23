//go:build darwin && arm64 && !ios

package ffi

import (
	"errors"
	"sync"
	"unsafe"
)

// The C library is libSystem, which every Go program on darwin already links; the runtime starts its threads with
// pthread_create and calls libSystem through its own trampolines, so thread-local state is valid on every thread and no
// hook is needed here (RUNTIME.md D1, D2). Symbols are imported by the linker's dynamic-import directive; assembly
// reaches them by name through thunks, since the linker cannot place an imported address in data.
//
//go:cgo_import_dynamic hwffi_dlopen dlopen "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic hwffi_dlsym dlsym "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic hwffi_dlerror dlerror "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic _ _ "/usr/lib/libSystem.B.dylib"

// Available reports whether this platform can call C functions.
const Available = true

// ffiNReg is the number of integer argument registers (AAPCS64).
const ffiNReg = 8

// ffiSyscall is package syscall's three-argument libc call (runtime/sys_darwin.go, syscall_syscall; syscall/syscall_darwin.go
// keeps the //go:linkname for external users): it enters the system-call state, switches to the thread's system stack,
// and calls fn(a1, a2, a3) with the C ABI (RUNTIME.md D3). It is used to call ffiTramp with the frame as a1; the results
// travel in the frame, so the three results here are ignored.
//
//go:linkname ffiSyscall syscall.syscall
func ffiSyscall(fn, a1, a2, a3 uintptr) (r1, r2, err uintptr)

func ffiTrampAddr() uintptr
func ffiDlopenAddr() uintptr
func ffiDlsymAddr() uintptr
func ffiDlerrorAddr() uintptr

// ffiFrame is the argument block of the assembly trampoline; offsets are
// fixed in the assembly file.
type ffiFrame struct {
	fn     uintptr
	nstack uintptr
	ret    uintptr
	ints   [8]uintptr
	stack  [MaxArgs]uintptr
}

// Frames live on the heap (which does not move) and are reused.
var ffiFrames = sync.Pool{New: func() any { return new(ffiFrame) }}

// callRaw fills a frame and runs the trampoline on the system stack.
func callRaw(fn uintptr, args []uintptr) uintptr {
	f := ffiFrames.Get().(*ffiFrame)
	f.fn = fn
	f.nstack = 0
	f.ints = [8]uintptr{}
	n := copy(f.ints[:ffiNReg], args)
	if len(args) > n {
		f.nstack = uintptr(copy(f.stack[:], args[n:]))
	}
	ffiSyscall(ffiTrampAddr(), uintptr(unsafe.Pointer(f)), 0, 0)
	r := f.ret
	*f = ffiFrame{}
	ffiFrames.Put(f)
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
