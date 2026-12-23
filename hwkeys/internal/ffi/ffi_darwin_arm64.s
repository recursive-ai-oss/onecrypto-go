//go:build darwin && arm64 && !ios

#include "textflag.h"

// C ABI: void tramp(ffiFrame *f), entered on the system stack through syscall.syscall (RUNTIME.md D3).
// Frame offsets: fn 0, nstack 8, ret 16, ints 24, stack 88 (22 words).
// Apple's arm64 ABI packs stack arguments by their size; every stack argument here is 8 bytes wide, so each takes one slot.
TEXT ffiTramp<>(SB),NOSPLIT|NOFRAME,$0
	STP.W (R29, R30), -32(RSP)
	MOVD RSP, R29
	MOVD R19, 16(RSP)
	MOVD R0, R19
	MOVD 8(R19), R1
	ADD $1, R1, R2
	AND $-2, R2
	LSL $3, R2
	MOVD RSP, R3
	SUB R2, R3, R3
	MOVD R3, RSP
	ADD $88, R19, R5
	MOVD $0, R4
copy:
	CMP R1, R4
	BGE copied
	MOVD (R5)(R4<<3), R6
	MOVD R6, (R3)(R4<<3)
	ADD $1, R4
	B copy
copied:
	MOVD 24(R19), R0
	MOVD 32(R19), R1
	MOVD 40(R19), R2
	MOVD 48(R19), R3
	MOVD 56(R19), R4
	MOVD 64(R19), R5
	MOVD 72(R19), R6
	MOVD 80(R19), R7
	MOVD 0(R19), R16
	BL (R16)
	MOVD R0, 16(R19)
	MOVD R29, RSP
	MOVD 16(RSP), R19
	LDP.P 32(RSP), (R29, R30)
	RET

TEXT ffiDlopenThunk<>(SB),NOSPLIT|NOFRAME,$0
	B hwffi_dlopen(SB)
TEXT ffiDlsymThunk<>(SB),NOSPLIT|NOFRAME,$0
	B hwffi_dlsym(SB)
TEXT ffiDlerrorThunk<>(SB),NOSPLIT|NOFRAME,$0
	B hwffi_dlerror(SB)

TEXT ·ffiTrampAddr(SB),NOSPLIT,$0-8
	MOVD $ffiTramp<>(SB), R0
	MOVD R0, ret+0(FP)
	RET
TEXT ·ffiDlopenAddr(SB),NOSPLIT,$0-8
	MOVD $ffiDlopenThunk<>(SB), R0
	MOVD R0, ret+0(FP)
	RET
TEXT ·ffiDlsymAddr(SB),NOSPLIT,$0-8
	MOVD $ffiDlsymThunk<>(SB), R0
	MOVD R0, ret+0(FP)
	RET
TEXT ·ffiDlerrorAddr(SB),NOSPLIT,$0-8
	MOVD $ffiDlerrorThunk<>(SB), R0
	MOVD R0, ret+0(FP)
	RET
