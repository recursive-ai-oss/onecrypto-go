//go:build linux && !android && arm64 && !cgo

#include "textflag.h"

// Runtime hooks for a program without runtime/cgo. Every fact used here, the
// Go source that states it and the releases checked (1.24.13, 1.25.8, 1.26.8)
// are rows F1-F26 of RUNTIME.md; the comments name the row.
//
// The runtime reads these variables to find the functions it calls for thread
// creation and startup when it believes C owns the threads (F1-F6). They are
// plain data because rt0_go reads _cgo_init before any package initializer
// runs (F22).

DATA _cgo_init+0(SB)/8, $ffiInit<>(SB)
GLOBL _cgo_init(SB), NOPTR, $8
DATA _cgo_thread_start+0(SB)/8, $ffiThreadStart<>(SB)
GLOBL _cgo_thread_start(SB), NOPTR, $8
DATA _cgo_notify_runtime_init_done+0(SB)/8, $ffiNop<>(SB)
GLOBL _cgo_notify_runtime_init_done(SB), NOPTR, $8
DATA runtime·_cgo_setenv+0(SB)/8, $ffiSetenv<>(SB)
GLOBL runtime·_cgo_setenv(SB), NOPTR, $8
DATA runtime·_cgo_unsetenv+0(SB)/8, $ffiUnsetenv<>(SB)
GLOBL runtime·_cgo_unsetenv(SB), NOPTR, $8
// Go 1.26 and later call this one from os.Clearenv; earlier releases never
// read it.
DATA runtime·_cgo_clearenv+0(SB)/8, $ffiClearenv<>(SB)
GLOBL runtime·_cgo_clearenv(SB), NOPTR, $8
GLOBL ffiKeyCreated<>(SB), NOPTR, $8
DATA _cgo_pthread_key_created+0(SB)/8, $ffiKeyCreated<>(SB)
GLOBL _cgo_pthread_key_created(SB), NOPTR, $8
GLOBL ffiSetg<>(SB), NOPTR, $8

// F4: runtime/asm_*.s rt0_go calls _cgo_init with the C ABI as init(g0, setg_gcc, 0, 0); the g0 stack bounds
// set by rt0_go are left alone (runtime/cgo would replace the low bound with the real stack's, F4 notes).
// C ABI: void init(G *g0, void (*setg)(void*), void *, void *)
TEXT ffiInit<>(SB),NOSPLIT|NOFRAME,$0
	MOVD $ffiSetg<>(SB), R2
	MOVD R1, (R2)
	RET

TEXT ffiNop<>(SB),NOSPLIT|NOFRAME,$0
	RET

// F10: runtime/env_posix.go calls this with &[2]*byte{key, value}.
// C ABI: void setenv(char *kv[2])
TEXT ffiSetenv<>(SB),NOSPLIT|NOFRAME,$0
	STP.W (R29, R30), -16(RSP)
	MOVD RSP, R29
	MOVD 8(R0), R1
	MOVD 0(R0), R0
	MOVD $1, R2
	BL hwffi_setenv(SB)
	LDP.P 16(RSP), (R29, R30)
	RET

TEXT ffiUnsetenv<>(SB),NOSPLIT|NOFRAME,$0
	STP.W (R29, R30), -16(RSP)
	MOVD RSP, R29
	MOVD 0(R0), R0
	BL hwffi_unsetenv(SB)
	LDP.P 16(RSP), (R29, R30)
	RET

// F11: runtime/runtime_clearenv.go (Go 1.26) calls this with a nil argument.
// C ABI: void clearenv(void *)
TEXT ffiClearenv<>(SB),NOSPLIT|NOFRAME,$0
	B hwffi_clearenv(SB)

// F6-F8: runtime/proc.go newm1 passes {g, tls, fn}; runtime/cgo gcc_linux_*.c is the model.
// C ABI: void threadStart(struct { G *g; void *tls; void (*fn)(void); } *ts)
// Starts a detached C-library thread that runs fn (the runtime's thread entry)
// with g installed, as runtime/cgo's _cgo_sys_thread_start does: all signals
// are blocked while the thread is created so that it cannot take one before the
// runtime has given it a g, and g.stack.hi carries the stack size (the runtime
// derives the low bound from the live stack pointer when stack.lo is 0).
// Frame: saved regs 16..40, attr 48, stack size 112, thread id 120,
// new mask 128, old mask 256.
TEXT ffiThreadStart<>(SB),NOSPLIT|NOFRAME,$0
	STP.W (R29, R30), -496(RSP)
	MOVD RSP, R29
	MOVD R19, 16(RSP)
	MOVD R20, 24(RSP)
	MOVD R21, 32(RSP)
	MOVD R0, R19
	MOVD $24, R0
	BL hwffi_malloc(SB)
	MOVD R0, R20
	MOVD 0(R19), R1
	MOVD R1, 0(R20)
	MOVD 8(R19), R1
	MOVD R1, 8(R20)
	MOVD 16(R19), R1
	MOVD R1, 16(R20)
	MOVD $-1, R1
	MOVD $0, R2
fillmask:
	ADD $128, RSP, R3
	MOVD R1, (R3)(R2<<3)
	ADD $1, R2
	CMP $16, R2
	BLT fillmask
	MOVD $2, R0 // SIG_SETMASK
	ADD $128, RSP, R1
	ADD $256, RSP, R2
	BL hwffi_pthread_sigmask(SB)
	ADD $48, RSP, R0
	BL hwffi_pthread_attr_init(SB)
	ADD $48, RSP, R0
	MOVD $1, R1 // PTHREAD_CREATE_DETACHED
	BL hwffi_pthread_attr_setdetachstate(SB)
	ADD $48, RSP, R0
	ADD $112, RSP, R1
	BL hwffi_pthread_attr_getstacksize(SB)
	MOVD 112(RSP), R1
	MOVD 0(R20), R2
	MOVD R1, 8(R2)
	ADD $120, RSP, R0
	ADD $48, RSP, R1
	MOVD $ffiThreadEntry<>(SB), R2
	MOVD R20, R3
	BL hwffi_pthread_create(SB)
	MOVW R0, R21
	MOVD $2, R0
	ADD $256, RSP, R1
	MOVD $0, R2
	BL hwffi_pthread_sigmask(SB)
	CBNZ R21, createfailed
	MOVD R29, RSP
	MOVD 16(RSP), R19
	MOVD 24(RSP), R20
	MOVD 32(RSP), R21
	LDP.P 496(RSP), (R29, R30)
	RET
createfailed:
	MOVD $2, R0
	MOVD $ffiCreateMsg<>(SB), R1
	MOVD $30, R2
	BL hwffi_write(SB)
	BL hwffi_abort(SB)
	RET

DATA ffiCreateMsg<>+0(SB)/8, $"\x68\x77\x6b\x65\x79\x73\x3a\x20"
DATA ffiCreateMsg<>+8(SB)/8, $"\x70\x74\x68\x72\x65\x61\x64\x5f"
DATA ffiCreateMsg<>+16(SB)/8, $"\x63\x72\x65\x61\x74\x65\x20\x66"
DATA ffiCreateMsg<>+24(SB)/8, $"\x61\x69\x6c\x65\x64\x0a\x00\x00"
GLOBL ffiCreateMsg<>(SB), RODATA, $32

// F9: the model is runtime/cgo threadentry and crosscall1 (gcc_amd64.S, gcc_arm64.S).
// C ABI: void *threadEntry(void *ts)
// The runtime's thread entry and setg are Go code that uses every register,
// so x19-x28 and the low halves of v8-v15, which the C ABI makes callee-saved,
// are saved here and restored when the entry returns (as runtime/cgo's
// crosscall1 does) because the C library continues after the thread function
// returns.
TEXT ffiThreadEntry<>(SB),NOSPLIT|NOFRAME,$0
	STP.W (R29, R30), -160(RSP)
	MOVD RSP, R29
	STP (R19, R20), 16(RSP)
	STP (R21, R22), 32(RSP)
	STP (R23, R24), 48(RSP)
	STP (R25, R26), 64(RSP)
	STP (R27, g), 80(RSP)
	FSTPD (F8, F9), 96(RSP)
	FSTPD (F10, F11), 112(RSP)
	FSTPD (F12, F13), 128(RSP)
	FSTPD (F14, F15), 144(RSP)
	MOVD R0, R19
	MOVD 0(R19), R20
	MOVD 16(R19), R21
	MOVD R19, R0
	BL hwffi_free(SB)
	MOVD R20, R0
	MOVD $ffiSetg<>(SB), R1
	MOVD (R1), R1
	BL (R1)
	BL (R21)
	FLDPD 96(RSP), (F8, F9)
	FLDPD 112(RSP), (F10, F11)
	FLDPD 128(RSP), (F12, F13)
	FLDPD 144(RSP), (F14, F15)
	LDP 16(RSP), (R19, R20)
	LDP 32(RSP), (R21, R22)
	LDP 48(RSP), (R23, R24)
	LDP 64(RSP), (R25, R26)
	LDP 80(RSP), (R27, g)
	MOVD R29, RSP
	LDP.P 160(RSP), (R29, R30)
	MOVD $0, R0
	RET
