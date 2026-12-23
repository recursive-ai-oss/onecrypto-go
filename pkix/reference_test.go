package pkix

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/der"
)

// matchKeyReference is the plain form of Name.MatchKey.
func matchKeyReference(n Name) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(n.RDNs)))
	for _, r := range n.RDNs {
		b.WriteByte('[')
		for _, a := range keysOf(r) {
			b.WriteString(a.oid + ":" + strconv.Itoa(len(a.value)) + ":" + a.value)
		}
		b.WriteByte(']')
	}
	return b.String()
}

// TestNameKeysAgree compares the short ways through name matching with the
// plain ones, over values of every kind the short ways take or leave.
func TestNameKeysAgree(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	alphabet := []byte{'a', 'b', 'A', 'Z', '@', '[', ' ', ' ', '\t', '\n', '\v', '\f', '\r', 0, 8, 14, 0x1c, 0x7f, 0x80, 0x85, 0xa0, 0xc2, 0xff}
	tags := []byte{0x0c, 0x13, 0x16, 0x12, 0x14, 0x1a, 0x1e, 0x1c, 0x04, 0x2c, 0x33, 0x8c}
	value := func() []byte {
		n := r.IntN(8)
		if r.IntN(20) == 0 {
			n = 120 + r.IntN(20)
		}
		v := []byte{tags[r.IntN(len(tags))], byte(n)}
		if n >= 0x80 {
			v = []byte{v[0], 0x81, byte(n)}
		}
		plain := r.IntN(2) == 0
		for range n {
			if plain {
				v = append(v, alphabet[r.IntN(9)])
			} else {
				v = append(v, alphabet[r.IntN(len(alphabet))])
			}
		}
		switch r.IntN(12) {
		case 0:
			v = v[:r.IntN(len(v))]
		case 1:
			v = append(v, 'x')
		}
		return v
	}
	name := func() Name {
		var n Name
		for range 1 + r.IntN(2) {
			var rdn RDN
			for range 1 + r.IntN(3)/2 {
				rdn = append(rdn, AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3 + 7*r.IntN(2)}, Value: value()})
			}
			n.RDNs = append(n.RDNs, rdn)
		}
		return n
	}
	for range 20000 {
		a, b := name(), name()
		if r.IntN(3) == 0 {
			b = a
		}
		if got, want := a.MatchKey(), matchKeyReference(a); got != want {
			t.Fatalf("%x: key %q, want %q", a.RDNs, got, want)
		}
		if got, want := a.Match(b), matchKeyReference(a) == matchKeyReference(b); got != want {
			t.Fatalf("%x and %x: match %v", a.RDNs, b.RDNs, got)
		}
	}
}

func TestRSAKeyDERAgrees(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	sizes := []int{1, 2, 7, 8, 9, 15, 16, 1000, 1007, 1008, 1016, 1023, 1024, 2047, 2048, 4096, 16384}
	for _, size := range sizes {
		for _, e := range []int{1, 3, 127, 128, 255, 256, 65537, 1<<31 - 1} {
			n := new(big.Int).Lsh(big.NewInt(1), uint(size-1))
			for i := range size - 1 {
				n.SetBit(n, i, uint(r.IntN(2)))
			}
			k := &rsa.PublicKey{N: n, E: e}
			if got, want := rsaKeyDER(k), x509.MarshalPKCS1PublicKey(k); !bytes.Equal(got, want) {
				t.Fatalf("%d bits, e %d: %x, want %x", size, e, got, want)
			}
		}
	}
}

// TestFieldsLengths reads lists around the number fields gathers at once.
func TestFieldsLengths(t *testing.T) {
	for n := range 40 {
		var content []byte
		for i := range n {
			content = append(content, 0x02, 0x01, byte(i))
		}
		e := der.Element{Constructed: true, Content: content}
		out, err := fields(e, n, "list")
		if err != nil || len(out) != n {
			t.Fatal(n, len(out), err)
		}
		if slices.ContainsFunc(out, func(c der.Element) bool { return len(c.Content) != 1 }) ||
			n > 0 && (out[0].Content[0] != 0 || out[n-1].Content[0] != byte(n-1)) {
			t.Fatal(n, "wrong elements")
		}
		if _, err := fields(e, n-1, "list"); n > 0 && err == nil {
			t.Fatal(n, "no limit")
		}
	}
}

// TestDuplicatesLengths has one identifier three times and another twice, on
// both sides of the length where Duplicates changes its way.
func TestDuplicatesLengths(t *testing.T) {
	for _, n := range []int{8, 32, 33, 40} {
		x := make(Extensions, n)
		for i := range x {
			x[i].ID = asn1.ObjectIdentifier{1, i}
		}
		x[1].ID, x[n-3].ID, x[n-2].ID, x[n-1].ID = x[0].ID, x[2].ID, x[0].ID, asn1.ObjectIdentifier{1, n - 1}
		want := []asn1.ObjectIdentifier{{1, 0}, {1, 2}}
		if got := x.Duplicates(); !slices.EqualFunc(got, want, asn1.ObjectIdentifier.Equal) {
			t.Error(n, got)
		}
	}
}
