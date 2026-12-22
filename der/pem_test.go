package der_test

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/der"
)

// The standard library's encoder writes what strict parsing takes.
func TestPEMAgainstStandardLibrary(t *testing.T) {
	for _, n := range []int{1, 47, 48, 49, 1000} {
		data := bytes.Repeat([]byte{0xa5}, n)
		want := pem.EncodeToMemory(&pem.Block{Type: "TEST DATA", Bytes: data})
		b, rest, err := der.DecodePEM(want)
		if err != nil || len(rest) != 0 || b.Label != "TEST DATA" || !bytes.Equal(b.Data, data) {
			t.Fatalf("%d: %v", n, err)
		}
		got, err := der.EncodePEM(b)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%d: encoding differs: %v", n, err)
		}
	}
}

func TestPEMRefusals(t *testing.T) {
	for _, c := range []struct {
		in     string
		lax    bool
		reason der.PEMReason
	}{
		{"", false, der.PEMNoBlock},
		{"-----BEGIN A-----\nYQ==\n", false, der.PEMMissingEnd},
		{"-----BEGIN A-----\nYQ==\n-----END B-----\n", false, der.PEMLabelMismatch},
		{"-----BEGIN A--\n", false, der.PEMLabel},
		{"-----BEGIN A-----\n!!!!\n-----END A-----\n", false, der.PEMBase64},
		{"-----BEGIN A-----\n YQ==\n-----END A-----\n", false, der.PEMLayout},
		{"-----BEGIN A-----\nX: y\n\nYQ==\n-----END A-----\n", false, der.PEMHeaders},
		{"-----BEGIN A-----\n X: y\n-----END A-----\n", true, der.PEMBadHeader},
		{"-----BEGIN A-----\nY\x00\n-----END A-----\n", true, der.PEMText},
	} {
		_, _, err := der.PEMOptions{Lax: c.lax}.Decode([]byte(c.in))
		var pe *der.PEMError
		if !errors.As(err, &pe) || pe.Reason != c.reason || !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%q: %v, want %s", c.in, err, c.reason)
		}
	}
	_, _, err := der.PEMOptions{MaxSize: 2}.Decode([]byte("-----BEGIN A-----\nYWJj\n-----END A-----\n"))
	if !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
}

// X.690 9 and 10: what CER and DER refuse, and where.
func TestEncodingRules(t *testing.T) {
	long := "048203e8" + hex.EncodeToString(make([]byte, 1000))
	for _, c := range []struct {
		in     string
		opts   der.Options
		reason der.Reason // empty: accepted
		offset int64
	}{
		{"2480" + long + "040161" + "0000", der.Options{CER: true}, "", 0},
		{"2480" + long + "0000", der.Options{CER: true}, der.ReasonConstructed, 0},
		{"3003020101", der.Options{CER: true}, der.ReasonLength, 0},
		{"300702010104810161", der.Options{DER: true}, der.ReasonNotCanonical, 5},
		{"300702010104056162", der.Options{DER: true}, der.ReasonTruncated, 5},
		{"300702010130800000", der.Options{DER: true}, der.ReasonLength, 5},
		{"0201010500", der.Options{}, der.ReasonTrailing, 3},
	} {
		data, _ := hex.DecodeString(c.in)
		_, err := c.opts.Decode(data)
		var se *der.SyntaxError
		switch {
		case c.reason == "":
			if err != nil {
				t.Errorf("%.20s: %v", c.in, err)
			}
		case !errors.As(err, &se) || se.Reason != c.reason || se.Offset != c.offset:
			t.Errorf("%.20s: %v %+v, want %s at %d", c.in, err, se, c.reason, c.offset)
		}
	}
	if _, err := (der.Options{}).Decode([]byte{5, 0, 0}); !errors.Is(err, der.ErrTrailingData) {
		t.Error(err)
	}
}

func TestFromBER(t *testing.T) {
	for in, want := range map[string]string{
		"3080020101a080040568656c6c6f00000000": "300c020101a007040568656c6c6f",
		"2c8004026162040263640000":             "0c0461626364",
		"2380030200aa030204b00000":             "030304aab0",
		"3081050282000101":                     "3003020101",
	} {
		data, _ := hex.DecodeString(in)
		got, err := der.Options{}.FromBER(data)
		if err != nil || hex.EncodeToString(got) != want {
			t.Errorf("%s: %x, %v", in, got, err)
		}
	}
}

func TestNames(t *testing.T) {
	for _, name := range []string{"id-ce-keyUsage", "id-sha256", "ecdsa-with-SHA256"} {
		oid, ok := der.OIDByName(name)
		if got, _ := der.OIDName(oid); !ok || got != name {
			t.Error(name, oid)
		}
	}
	d, ok := der.DigestByOID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2})
	if !ok || d.Name != "sha384" || d.Size != d.Hash.Size() {
		t.Error(d)
	}
}

func FuzzPEM(f *testing.F) {
	f.Add([]byte("-----BEGIN A-----\nX: y\n z\n\nYQ==\n-----END A-----\n"), true)
	f.Add([]byte("-----BEGIN A-----\nYQ==\n-----END A-----\n"), false)
	f.Fuzz(func(t *testing.T, data []byte, lax bool) {
		o := der.PEMOptions{Lax: lax, MaxSize: 1 << 16}
		b, rest, err := o.Decode(data)
		if err != nil {
			return
		}
		if len(rest) >= len(data) {
			t.Fatal("no progress")
		}
		out, err := der.EncodePEM(b)
		if err != nil {
			return // lax parsing takes headers the writer does not
		}
		again, _, err := der.PEMOptions{Lax: lax}.Decode(out)
		if err == nil && !bytes.Equal(again.Data, b.Data) {
			t.Fatal("data changed")
		}
	})
}

func FuzzFromBER(f *testing.F) {
	f.Add([]byte{0x30, 0x80, 2, 1, 1, 0x24, 0x80, 4, 1, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, o := range []der.Options{{DER: true}, {CER: true}} {
			_, _ = o.Decode(data)
		}
		out, err := der.Options{}.FromBER(data)
		if err != nil {
			return
		}
		again, err := der.Options{}.FromBER(out)
		if err != nil || !bytes.Equal(out, again) {
			t.Fatal("not stable", err)
		}
	})
}

func ExampleDecodePEM() {
	b, _, err := der.DecodePEM([]byte("-----BEGIN TEST-----\nMAMCAQE=\n-----END TEST-----\n"))
	fmt.Printf("%s %x %v\n", b.Label, b.Data, err)
	// Output: TEST 3003020101 <nil>
}

func ExampleEncodePEM() {
	out, _ := der.EncodePEM(&der.PEMBlock{Label: "TEST", Data: []byte{5, 0}})
	fmt.Print(string(out))
	// Output:
	// -----BEGIN TEST-----
	// BQA=
	// -----END TEST-----
}

func ExampleOptions_FromBER() {
	out, _ := der.Options{}.FromBER([]byte{0x30, 0x80, 2, 1, 1, 0, 0})
	fmt.Printf("%x\n", out)
	// Output: 3003020101
}

func ExampleDigestByName() {
	d, _ := der.DigestByName("sha256")
	fmt.Println(d.OID, d.Size)
	// Output: 2.16.840.1.101.3.4.2.1 32
}

func ExampleOIDName() {
	oid, _ := der.OIDByName("id-ce-keyUsage")
	name, _ := der.OIDName(oid)
	fmt.Println(oid, name)
	// Output: 2.5.29.15 id-ce-keyUsage
}
