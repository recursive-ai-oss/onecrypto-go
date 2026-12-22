package packet

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/policy"
)

// The sample v6 certificate of RFC 9580 A.3.
const rfcV6Key = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xioGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laPCsQYf
GwoAAABCBYJjh3/jAwsJBwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxy
KwwfHifBilZwj2Ul7Ce62azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lw
gyU2kCcUmKfvBXbAf6rhRYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaE
QsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBM4qBmOHf+MZAAAAIIaTJINn
+eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1wpsGGBsKAAAALAWCY4d/4wKbDCIh
BssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce62azJAAAAAAQBIKbpGG2dWTX8
j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDEM0g12vYxoWM8Y81W+bHBw805
I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg==
-----END PGP PUBLIC KEY BLOCK-----`

func sample(t testing.TB) []byte {
	a, err := DecodeArmor([]byte(rfcV6Key), nil)
	if err != nil {
		t.Fatal(err)
	}
	return a.Data
}

func TestParseRewrite(t *testing.T) {
	data := sample(t)
	ps, err := Parse(data, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 4 {
		t.Fatalf("%d packets", len(ps))
	}
	var out []byte
	for _, p := range ps {
		if out, err = Append(out, p); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(out, data) {
		t.Fatal("rewrite differs")
	}
	// Every cut inside a packet is refused.
	ends := map[int]bool{}
	for r, n := data, 0; len(r) > 0; {
		_, _, _, rest, err := split(r, policy.Limits{}.WithDefaults())
		if err != nil {
			t.Fatal(err)
		}
		n += len(r) - len(rest)
		ends[n], r = true, rest
	}
	for i := 1; i < len(data); i++ {
		if _, err := Parse(data[:i], policy.Limits{}); !ends[i] && !errors.Is(err, onecrypto.ErrFormat) {
			t.Fatalf("cut at %d: %v", i, err)
		}
	}
	for _, l := range []policy.Limits{{MaxPackets: 3}, {MaxSubpackets: 2}, {MaxPacketSize: 10}} {
		if _, err := Parse(data, l); !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", l, err)
		}
	}
}

func TestPartialLengths(t *testing.T) {
	body := append([]byte{'b', 0, 0, 0, 0, 0}, bytes.Repeat([]byte{7}, 3000)...)
	f := &Framed{Framing: Framing{Partial: []uint8{9, 10}}, Packet: &Literal{Format: 'b', Data: body[6:]}}
	data, err := Append(nil, f)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReader(bytes.NewReader(data))
	h, br, err := r.Next()
	if err != nil || h.Tag != TagLiteralData || h.Length != -1 {
		t.Fatal(h, err)
	}
	if got, err := io.ReadAll(br); err != nil || !bytes.Equal(got, body) {
		t.Fatal(len(got), err)
	}
	if _, _, err := r.Next(); err != io.EOF {
		t.Fatal(err)
	}
	for _, cut := range []int{len(data) - 1, 600} {
		r := NewReader(bytes.NewReader(data[:cut]))
		_, br, err := r.Next()
		if err == nil {
			_, err = io.ReadAll(br)
		}
		if !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("cut %d: %v", cut, err)
		}
	}
}

func TestArmor(t *testing.T) {
	data := sample(t)
	var b bytes.Buffer
	w, err := NewArmorWriter(&b, ArmorPublicKey, &ArmorWriterOptions{Checksum: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range data {
		w.Write([]byte{c})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	a, err := DecodeArmor(b.Bytes(), &ArmorOptions{Strict: true})
	if err != nil || !a.Checksum || !bytes.Equal(a.Data, data) {
		t.Fatal(err)
	}
	cut := b.Bytes()[:b.Len()-40]
	if _, err := DecodeArmor(cut, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Fatal(err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sample(f))
	f.Add([]byte{0xcb, 0x06, 'b', 0, 0, 0, 0, 0})
	f.Add([]byte{0xa3, 0x01, 0x78})
	f.Fuzz(func(t *testing.T, data []byte) {
		l := policy.Limits{MaxPackets: 100, MaxPacketSize: 1 << 16, MaxContentSize: 1 << 16}
		r := NewReader(bytes.NewReader(data))
		for range 100 {
			_, body, err := r.Next()
			if err != nil {
				break
			}
			if _, err := io.Copy(io.Discard, body); err != nil {
				break
			}
		}
		ps, err := Parse(data, l)
		if err != nil {
			return
		}
		var out []byte
		for _, p := range ps {
			if out, err = Append(out, p); err != nil {
				t.Fatal("accepted packet does not re-encode:", err)
			}
		}
		if _, err := Parse(out, l); err != nil {
			t.Fatal("rewritten data does not parse:", err)
		}
	})
}

func FuzzDecodeArmor(f *testing.F) {
	f.Add([]byte(rfcV6Key))
	f.Fuzz(func(t *testing.T, data []byte) {
		if a, err := DecodeArmor(data, nil); err == nil && len(a.Data) > len(data) {
			t.Fatal("armor grew")
		}
	})
}
