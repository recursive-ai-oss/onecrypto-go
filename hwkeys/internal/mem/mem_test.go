package mem

import (
	"bytes"
	"testing"

	"recursiveai.org/go/onecrypto/hwkeys/internal/ffi"
)

func TestPinsAndRead(t *testing.T) {
	if !ffi.Available {
		t.Skip("no foreign memory on this platform")
	}
	var p Pins
	buf, addr := p.Alloc(5)
	copy(buf, "12345")
	got := Read(addr, 3)
	if string(got) != "123" {
		t.Fatalf("Read = %q", got)
	}
	if Read(0, 3) != nil || Read(addr, 0) != nil || Read(addr, -1) != nil {
		t.Error("Read of nothing")
	}
	if _, empty := p.Alloc(0); empty == 0 {
		t.Error("an empty buffer at address 0")
	}
	p.Free()
	if !bytes.Equal(buf, make([]byte, 5)) || string(got) != "123" {
		t.Errorf("after Free: %q, copy %q", buf, got)
	}
}
