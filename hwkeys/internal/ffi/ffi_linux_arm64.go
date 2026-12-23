//go:build linux && !android && arm64

package ffi

// ffiNReg is the number of integer argument registers (AAPCS64).
const ffiNReg = 8
