package der_test

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/der"
)

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRules(t *testing.T) {
	// Encodings read off X.690. want is the category under BER, strict under DER.
	checkParseRules(t, []parseRule{
		{"sequence", "30060201010101ff", nil, nil},
		{"indefinite", "30800201010000", nil, onecrypto.ErrFormat},
		{"long length", "04810161", nil, onecrypto.ErrFormat},
		{"constructed string", "2403040161", nil, onecrypto.ErrFormat},
		{"boolean 01", "010101", nil, onecrypto.ErrFormat},
		{"padding bits", "030204ff", nil, onecrypto.ErrFormat},
		{"nested indefinite", "300430800000", nil, onecrypto.ErrFormat},
		{"truncated", "04056865", onecrypto.ErrFormat, onecrypto.ErrFormat},
		{"trailing", "050000", onecrypto.ErrFormat, onecrypto.ErrFormat},
		{"no end of contents", "3080020101", onecrypto.ErrFormat, onecrypto.ErrFormat},
		{"stray end of contents", "30020000", nil, onecrypto.ErrFormat},
		{"primitive sequence", "1000", onecrypto.ErrFormat, onecrypto.ErrFormat},
		{"constructed integer", "2203020101", onecrypto.ErrFormat, onecrypto.ErrFormat},
		{"low tag in high form", "1f020101", onecrypto.ErrFormat, onecrypto.ErrFormat},
		{"reserved length", "04ff00", onecrypto.ErrFormat, onecrypto.ErrFormat},
		{"huge length", "0484ffffffff", onecrypto.ErrFormat, onecrypto.ErrFormat},
	})
}

// parseRule is an encoding and what each reading makes of it.
type parseRule struct {
	name, in    string
	ber, strict error
}

func checkParseRules(t *testing.T, rules []parseRule) {
	t.Helper()
	for _, c := range rules {
		for _, strict := range []bool{false, true} {
			want := c.ber
			if strict {
				want = c.strict
			}
			_, err := der.Options{DER: strict}.Decode(unhex(t, c.in))
			// A stray end-of-contents inside a definite element shows when its
			// children are read.
			if c.name == "stray end of contents" && !strict {
				e, _ := der.Options{}.Decode(unhex(t, c.in))
				if _, err := e.Children(); !errors.Is(err, onecrypto.ErrFormat) {
					t.Errorf("%s children: %v", c.name, err)
				}
			}
			if want == nil && err != nil || want != nil && !errors.Is(err, want) {
				t.Errorf("%s strict=%v: got %v, want %v", c.name, strict, err, want)
			}
		}
	}
}

func TestDepthAndCountLimits(t *testing.T) {
	deep := []byte{5, 0}
	for range 100 {
		deep = append(der.AppendHeader(nil, der.ClassUniversal, der.TagSequence, true, len(deep)), deep...)
	}
	walk := func(o der.Options, data []byte) error {
		e, err := o.Decode(data)
		for err == nil && e.Constructed {
			var kids []der.Element
			if kids, err = e.Children(); err == nil && len(kids) > 0 {
				e = kids[0]
				continue
			}
			break
		}
		return err
	}
	indefinite := append(bytes.Repeat([]byte{0x30, 0x80}, 100000), bytes.Repeat([]byte{0, 0}, 100000)...)
	for name, err := range map[string]error{
		"definite":   walk(der.Options{}, deep),
		"strict":     walk(der.Options{DER: true}, deep),
		"indefinite": walk(der.Options{}, indefinite),
		"elements":   walk(der.Options{MaxElements: 2}, unhex(t, "3006050005000500")),
	} {
		if !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := walk(der.Options{MaxDepth: 101}, deep); err != nil {
		t.Error(err)
	}
}

func TestBuilderRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, 127, 128, 255, 256, -1, -128, -129, -256, 1<<63 - 1, -1 << 63} {
		var b der.Builder
		b.Int64(v)
		out, err := b.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		e, err := der.Options{DER: true}.Decode(out)
		if err != nil {
			t.Fatalf("%d: %x: %v", v, out, err)
		}
		if got, err := e.Int64(); err != nil || got != v {
			t.Errorf("Int64 %d: %d %v", v, got, err)
		}
		if got, err := e.BigInt(); err != nil || got.Cmp(big.NewInt(v)) != 0 {
			t.Errorf("BigInt %d: %v %v", v, got, err)
		}
	}
	oid := asn1.ObjectIdentifier{2, 999, 1, 113549}
	at := time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC)
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(oid)
		b.Time(at)
		b.Time(at.Add(time.Second))
		b.Set(func(b *der.Builder) { b.Int64(2); b.Int64(1) })
		b.Bool(true)
		b.BitString([]byte{1})
	})
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	e, err := der.Options{DER: true}.Decode(out)
	if err != nil {
		t.Fatal(err)
	}
	f, err := e.Children()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := f[0].OID(); !got.Equal(oid) {
		t.Error("oid", got)
	}
	for i, want := range []time.Time{at, at.Add(time.Second)} {
		if got, err := f[1+i].Time(); err != nil || !got.Equal(want) {
			t.Error("time", got, err)
		}
	}
	if f[1].Tag != der.TagUTCTime || f[2].Tag != der.TagGeneralizedTime {
		t.Error("time types", f[1].Tag, f[2].Tag)
	}
	var bad der.Builder
	bad.Sequence(func(b *der.Builder) { b.OID(asn1.ObjectIdentifier{3}) })
	if _, err := bad.Bytes(); err == nil {
		t.Error("invalid OID accepted")
	}
}

// stream reads every element of data through a Reader, entering constructed
// ones, and returns the primitive contents.
func stream(data []byte) ([]byte, error) {
	r := der.NewReader(bytes.NewReader(data), der.Options{})
	var out []byte
	for {
		h, err := r.Next()
		switch {
		case err == io.EOF:
			if r.Depth() == 0 {
				return out, nil
			}
			err = r.Exit()
		case err != nil:
		case h.Is(der.ClassUniversal, der.TagOctetString):
			var v []byte
			v, err = io.ReadAll(r.OctetString())
			out = append(out, v...)
		case h.Constructed:
			err = r.Enter()
		}
		if err != nil {
			return nil, err
		}
	}
}

func TestStream(t *testing.T) {
	var buf bytes.Buffer
	w := der.NewWriter(&buf)
	w.Open(der.ClassUniversal, der.TagSequence)
	w.Open(der.ClassContext, 0)
	os, err := w.OctetString(der.ClassUniversal, der.TagOctetString, 7)
	if err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("streamed content "), 1000)
	for _, c := range bytes.SplitAfter(content, []byte(" ")) {
		os.Write(c)
	}
	for _, closer := range []io.Closer{os, w, w} {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if w.Close() == nil {
		t.Error("closed more than was opened")
	}
	encoded := buf.Bytes()

	got, err := stream(encoded)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatal(len(got), err)
	}
	e, err := der.Options{}.Decode(encoded)
	if err != nil || !e.Indefinite {
		t.Fatal(err)
	}
	// Skipping and buffering the whole element agree with parsing it.
	r := der.NewReader(bytes.NewReader(encoded), der.Options{})
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	whole, err := r.Element(len(encoded))
	if err != nil || !bytes.Equal(whole.Raw, encoded) {
		t.Fatal(err)
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatal(err)
	}
	r = der.NewReader(bytes.NewReader(encoded), der.Options{})
	r.Next()
	if _, err := r.Element(len(encoded) - 1); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("limit:", err)
	}
	// Truncation anywhere is an error, never a clean end.
	for n := 1; n < len(encoded); n += 1 + n/50 {
		if _, err := stream(encoded[:n]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Fatalf("truncated at %d: %v", n, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"30060201010101ff", "30800201010000", "2480040161240004016200000000",
		"a08004066162636465660000", "3106020101020102", "170d3439313233313233353935395a"} {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var walk func(e der.Element)
		walk = func(e der.Element) {
			e.OctetString()
			e.Time()
			e.Text()
			e.OID()
			e.BigInt()
			e.BitString()
			kids, _ := e.Children()
			for _, k := range kids {
				walk(k)
			}
		}
		o := der.Options{MaxDepth: 16}
		e, _, err := o.Parse(data)
		if err == nil {
			walk(e)
			// What parses re-parses to the same element.
			if again, err := o.Decode(e.Raw); err != nil || !bytes.Equal(again.Content, e.Content) {
				t.Fatalf("re-parse: %v", err)
			}
		}
		if s, err := (der.Options{DER: true, MaxDepth: 16}).Decode(data); err == nil {
			// DER has one header per element.
			h := der.AppendHeader(nil, s.Class, s.Tag, s.Constructed, len(s.Content))
			if !bytes.Equal(append(h, s.Content...), data) {
				t.Fatalf("accepted a non-canonical header: %x", data)
			}
		}
		stream(data)
	})
}

func TestChildrenMax(t *testing.T) {
	e, err := der.Options{}.Decode([]byte{0x30, 6, 5, 0, 5, 0, 5, 0})
	if err != nil {
		t.Fatal(err)
	}
	if f, err := e.ChildrenMax(3); err != nil || len(f) != 3 {
		t.Error(len(f), err)
	}
	var limit *der.LimitError
	if f, err := e.ChildrenMax(2); f != nil || !errors.As(err, &limit) {
		t.Error(len(f), err)
	}
}
