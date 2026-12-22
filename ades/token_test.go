package ades

import (
	"testing"
	"time"
)

func FuzzTimestampToken(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x11, 0x02, 0x01, 0x01, 0x06, 0x01, 0x2a, 0x30, 0x00, 0x02, 0x01, 0x01, 0x18, 0x04, '2', '0', '2', '6'})
	o := (&VerifyOptions{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}).clone()
	f.Fuzz(func(t *testing.T, data []byte) {
		if tok, err := newValidator(&o, &evidence{}).token(data); err == nil && tok.signer == nil {
			t.Fatal("a token without a signer")
		}
		if tok, err := readTSTInfo(data); err == nil && (tok.hash == 0 || tok.time.IsZero()) {
			t.Fatal("an incomplete TSTInfo")
		}
	})
}
