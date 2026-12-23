//go:build linux && !android && amd64 && !cgo

#include "textflag.h"

// Runtime hooks for a program without runtime/cgo. Every fact used here, the
// Go source that states it and the releases checked (1.24.13, 1.25.8, 1.26.8)
// are rows F1-F26 of RUNTIME.md; the comments name the row.
//
// The runtime reads these variables to find the functions it calls for thread
// creation and startup when it believes C owns the threads (F1-F6). They are
// plain data because rt0_go reads _cgo_init before any package initializer
// runs (F22).

#define ffiCreateMsgLen 30

// Runtime hooks. The runtime reads these variables to find the functions it
// calls for thread creation and startup when it believes C owns the threads.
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

// F5: the runtime's function that installs g in thread-local storage, handed to
// ffiInit at startup.
GLOBL ffiSetg<>(SB), NOPTR, $8

// F4: runtime/asm_*.s rt0_go calls _cgo_init with the C ABI as init(g0, setg_gcc, 0, 0); the g0 stack bounds
// set by rt0_go are left alone (runtime/cgo would replace the low bound with the real stack's, F4 notes).
// C ABI: void init(G *g0, void (*setg)(void*), void *, void *)
TEXT ffiInit<>(SB),NOSPLIT|NOFRAME,$0
	MOVQ SI, ffiSetg<>(SB)
	RET

TEXT ffiNop<>(SB),NOSPLIT|NOFRAME,$0
	RET

// F10: runtime/env_posix.go calls this with &[2]*byte{key, value}.
// C ABI: void setenv(char *kv[2]) keeps the C environment in step with os.Setenv.
TEXT ffiSetenv<>(SB),NOSPLIT|NOFRAME,$0
	PUSHQ BP
	MOVQ SP, BP
	MOVQ 8(DI), SI
	MOVQ 0(DI), DI
	MOVQ $1, DX
	CALL hwffi_setenv(SB)
	POPQ BP
	RET

TEXT ffiUnsetenv<>(SB),NOSPLIT|NOFRAME,$0
	PUSHQ BP
	MOVQ SP, BP
	MOVQ 0(DI), DI
	CALL hwffi_unsetenv(SB)
	POPQ BP
	RET

// F11: runtime/runtime_clearenv.go (Go 1.26) calls this with a nil argument.
// C ABI: void clearenv(void *)
TEXT ffiClearenv<>(SB),NOSPLIT|NOFRAME,$0
	JMP hwffi_clearenv(SB)

// F6-F8: runtime/proc.go newm1 passes {g, tls, fn}; runtime/cgo gcc_linux_*.c is the model.
// C ABI: void threadStart(struct { G *g; void *tls; void (*fn)(void); } *ts)
// Starts a detached C-library thread that runs fn (the runtime's thread entry)
// with g installed, as runtime/cgo's _cgo_sys_thread_start does: all signals
// are blocked while the thread is created so that it cannot take one before the
// runtime has given it a g, and g.stack.hi carries the stack size (the runtime
// derives the low bound from the live stack pointer when stack.lo is 0).
// Frame: attr 0, stack size 64, thread id 72, new mask 128, old mask 256.
TEXT ffiThreadStart<>(SB),NOSPLIT|NOFRAME,$0
	PUSHQ BP
	MOVQ SP, BP
	PUSHQ BX
	PUSHQ R12
	SUBQ $512, SP
	MOVQ DI, R12
	MOVQ $24, DI
	CALL hwffi_malloc(SB)
	MOVQ AX, BX
	MOVQ 0(R12), CX
	MOVQ CX, 0(BX)
	MOVQ 8(R12), CX
	MOVQ CX, 8(BX)
	MOVQ 16(R12), CX
	MOVQ CX, 16(BX)
	XORQ CX, CX
fillmask:
	MOVQ $-1, 128(SP)(CX*8)
	INCQ CX
	CMPQ CX, $16
	JLT fillmask
	MOVL $2, DI // SIG_SETMASK
	LEAQ 128(SP), SI
	LEAQ 256(SP), DX
	CALL hwffi_pthread_sigmask(SB)
	LEAQ 0(SP), DI
	CALL hwffi_pthread_attr_init(SB)
	LEAQ 0(SP), DI
	MOVL $1, SI // PTHREAD_CREATE_DETACHED
	CALL hwffi_pthread_attr_setdetachstate(SB)
	LEAQ 0(SP), DI
	LEAQ 64(SP), SI
	CALL hwffi_pthread_attr_getstacksize(SB)
	MOVQ 64(SP), CX
	MOVQ 0(BX), DX
	MOVQ CX, 8(DX)
	LEAQ 72(SP), DI
	LEAQ 0(SP), SI
	LEAQ ffiThreadEntry<>(SB), DX
	MOVQ BX, CX
	CALL hwffi_pthread_create(SB)
	MOVL AX, R12
	MOVL $2, DI
	LEAQ 256(SP), SI
	XORL DX, DX
	CALL hwffi_pthread_sigmask(SB)
	TESTL R12, R12
	JNZ createfailed
	ADDQ $512, SP
	POPQ R12
	POPQ BX
	POPQ BP
	RET
createfailed:
	MOVL $2, DI
	LEAQ ffiCreateMsg<>(SB), SI
	MOVQ $ffiCreateMsgLen, DX
	CALL hwffi_write(SB)
	CALL hwffi_abort(SB)
	RET

DATA ffiCreateMsg<>+0(SB)/8, $"\x68\x77\x6b\x65\x79\x73\x3a\x20"
DATA ffiCreateMsg<>+8(SB)/8, $"\x70\x74\x68\x72\x65\x61\x64\x5f"
DATA ffiCreateMsg<>+16(SB)/8, $"\x63\x72\x65\x61\x74\x65\x20\x66"
DATA ffiCreateMsg<>+24(SB)/8, $"\x61\x69\x6c\x65\x64\x0a\x00\x00"
GLOBL ffiCreateMsg<>(SB), RODATA, $32

// F9: the model is runtime/cgo threadentry and crosscall1 (gcc_amd64.S, gcc_arm64.S).
// C ABI: void *threadEntry(void *ts)
TEXT ffiThreadEntry<>(SB),NOSPLIT|NOFRAME,$0
	PUSHQ BP
	MOVQ SP, BP
	PUSHQ BX
	PUSHQ R12
	PUSHQ R13
	PUSHQ R14
	PUSHQ R15
	SUBQ $8, SP
	MOVQ DI, BX
	MOVQ 0(BX), R12
	MOVQ 16(BX), R13
	MOVQ BX, DI
	CALL hwffi_free(SB)
	MOVQ R12, DI
	MOVQ ffiSetg<>(SB), AX
	CALL AX
	CALL R13
	ADDQ $8, SP
	POPQ R15
	POPQ R14
	POPQ R13
	POPQ R12
	POPQ BX
	POPQ BP
	XORL AX, AX
	RET
