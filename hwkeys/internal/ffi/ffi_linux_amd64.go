//go:build linux && !android && amd64

package ffi

// ffiNReg is the number of integer argument registers (System V AMD64).
const ffiNReg = 6
