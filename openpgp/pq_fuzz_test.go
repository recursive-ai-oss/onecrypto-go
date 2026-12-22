package openpgp

import (
	"bytes"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func FuzzGnuPGCompositeFields(f *testing.F) {
	f.Add([]byte("(13:composite-key(11:private-key(3:ecc(1:d2:ab)))(11:private-key(8:kyber768(1:s2:cd))))"), false)
	f.Add([]byte("(1:a(1:b(1:c(1:d1:e))))"), true)
	f.Fuzz(func(t *testing.T, data []byte, littleEndian bool) {
		pub := &packet.PublicKey{Algorithm: packet.Kyber, Curve: oidCurve25519}
		if littleEndian {
			pub.Curve = oidX448
		}
		out, err := gnupgCompositeFields(pub, bytes.Clone(data))
		if err != nil {
			return
		}
		_, rest, err := packet.ParseMPIs(out, 1, policy.Limits{})
		if err != nil || len(rest) < 4 || len(out) > len(data)+8 {
			t.Fatalf("%d octets from %d, %v", len(out), len(data), err)
		}
	})
}
