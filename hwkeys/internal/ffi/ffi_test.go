//go:build (linux && !android && (amd64 || arm64)) || (darwin && arm64 && !ios)

package ffi

import (
	"runtime"
	"sync"
	"testing"
	"unsafe"
)

func libc(t *testing.T, name string) uintptr {
	t.Helper()
	lib, err := Open("libc.so.6", "/usr/lib/libSystem.B.dylib")
	if err != nil {
		t.Fatal(err)
	}
	fn, err := Sym(lib, name)
	if err != nil {
		t.Fatal(err)
	}
	return fn
}

// Each call recurses first, so that the goroutine's stack has to grow while the
// pointer argument is live (RUNTIME.md F16).
//
//go:noinline
func deep(n int, f func()) {
	var pad [256]byte
	if n > 0 {
		deep(n-1, f)
	} else {
		f()
	}
	runtime.KeepAlive(&pad)
}

func TestPointerArgumentSurvivesStackGrowth(t *testing.T) {
	strlen := libc(t, "strlen")
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			deep(i, func() {
				var s [13]byte
				copy(s[:], "hello, world")
				if n := Call(strlen, uintptr(unsafe.Pointer(&s[0]))); n != 12 {
					t.Errorf("strlen = %d", n)
				}
			})
		}()
	}
	wg.Wait()
}

// Threads the runtime starts while C owns thread creation must have valid
// thread-local state of their own.
func TestManyThreads(t *testing.T) {
	self := libc(t, "pthread_self")
	var mu sync.Mutex
	seen := map[uintptr]bool{}
	var wg, started sync.WaitGroup
	started.Add(32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			p := Call(self)
			started.Done()
			started.Wait()
			mu.Lock()
			seen[p] = true
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != 32 {
		t.Fatalf("%d distinct threads of 32", len(seen))
	}
}

// Arguments beyond the registers travel on the stack.
func TestStackArguments(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("snprintf is variadic, which Apple's arm64 ABI passes differently")
	}
	snprintf := libc(t, "snprintf")
	var pinner runtime.Pinner
	defer pinner.Unpin()
	out, format := make([]byte, 128), make([]byte, 32)
	pinner.Pin(&out[0])
	pinner.Pin(&format[0])
	outAddr, formatAddr := uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&format[0]))
	copy(format, "%d %d %d %d %d %d %d %d")
	n := int(int32(Call(snprintf, outAddr, 128, formatAddr, 1, 2, 3, 4, 5, 6, 7, 8)))
	if got := string(out[:n]); got != "1 2 3 4 5 6 7 8" {
		t.Fatalf("got %q", got)
	}
	if got := GoString(outAddr, 3); got != "1 2" {
		t.Fatalf("GoString = %q", got)
	}
	if got := string(Bytes(outAddr, 3)); got != "1 2" {
		t.Fatalf("Bytes = %q", got)
	}
}
