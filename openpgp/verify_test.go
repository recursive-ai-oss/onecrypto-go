package openpgp

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

var testTime = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

func read(t testing.TB, name string) []byte {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ring(t testing.TB, name string) Keyring {
	r, err := ParseCertificates(read(t, name), policy.Limits{})
	if err != nil {
		t.Fatal(name, err)
	}
	return r
}

func options(t testing.TB, cert string) *VerifyOptions {
	return &VerifyOptions{Signers: ring(t, cert), Time: testTime}
}

func detached(sig, content []byte, o *VerifyOptions) (*Result, error) {
	return VerifyDetached(bytes.NewReader(sig), bytes.NewReader(content), o)
}

func TestRFC9580Samples(t *testing.T) {
	o := options(t, "a3-v6-cert.asc")
	var out bytes.Buffer
	if _, err := VerifyCleartext(&out, bytes.NewReader(read(t, "a6-cleartext.asc")), o); err != nil {
		t.Fatal(err)
	}
	const want = "What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
	if content, _, err := VerifyBytes(read(t, "a7-inline.asc"), o); err != nil || len(content) == 0 {
		t.Fatal(err)
	}
}

func TestIndependentSignatures(t *testing.T) {
	content, text := read(t, "binary"), read(t, "text")
	for _, n := range []string{"gpg-rsa3072", "gpg-ed25519", "gpg-dsa2048", "gpg-nistp256", "gpg-nistp384", "gpg-nistp521", "sq-v4-ed25519", "sq-v6-ed25519", "sq-v6-rsa3072"} {
		t.Run(n, func(t *testing.T) {
			o := options(t, n+".pub.asc")
			sig := read(t, n+".binary.sig")
			r, err := detached(sig, content, o)
			if err != nil || r.Signatures[0].Status != StatusValid || r.Signatures[0].Signer != o.Signers[0] {
				t.Fatal(err)
			}
			if _, err := detached(sig, append([]byte{1}, content...), o); !errors.Is(err, onecrypto.ErrTampered) {
				t.Error("altered content:", err)
			}
			if _, err := detached(sig, content, options(t, "a3-v6-cert.asc")); !errors.Is(err, onecrypto.ErrWrongKey) {
				t.Error("wrong certificate:", err)
			}
			// Every bit matters except those of hints and lengths that other
			// forms also express; no altered signature is accepted with
			// another meaning.
			want := r.Signatures[0]
			for i := range sig {
				bad := bytes.Clone(sig)
				bad[i] ^= 1
				r, err := detached(bad, content, o)
				if err == nil && (r.Signatures[0].Created != want.Created || r.Signatures[0].Key != want.Key) {
					t.Fatalf("bit flip at %d changes what is accepted", i)
				}
			}
			flipped := bytes.Clone(sig)
			flipped[len(flipped)-1] ^= 1
			if _, err := detached(flipped, content, o); !errors.Is(err, onecrypto.ErrTampered) {
				t.Error("altered signature value:", err)
			}
			for i := range sig {
				if _, err := detached(sig[:i], content, o); err == nil {
					t.Fatal("truncated at", i)
				}
			}
			inline := read(t, n+".inline.pgp")
			if _, _, err := VerifyBytes(inline, o); err != nil {
				t.Error("inline:", err)
			}
			for i := range inline {
				if out, _, err := VerifyBytes(inline[:i], o); err == nil || out != nil {
					t.Fatal("inline truncated at", i)
				}
			}
			if _, err := VerifyCleartext(new(bytes.Buffer), bytes.NewReader(read(t, n+".clear.asc")), o); err != nil {
				t.Error("cleartext:", err)
			}
			if n[0] == 'g' {
				if _, err := detached(read(t, n+".text.sig.asc"), text, o); err != nil {
					t.Error("text:", err)
				}
			}
		})
	}
}

func TestCompressed(t *testing.T) {
	o := options(t, "gpg-ed25519.pub.asc")
	for _, n := range []string{"zip", "zlib", "bzip2"} {
		msg := read(t, "gpg-ed25519-compressed-"+n+".inline.pgp")
		if _, _, err := VerifyBytes(msg, o); err != nil {
			t.Error(n, err)
		}
		small := *o
		small.Policy = policy.Standard()
		small.Policy.Limits.MaxDecompressedSize = 8
		if _, _, err := VerifyBytes(msg, &small); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(n, "limit:", err)
		}
	}
}

// A short compressed message must not make a one-call form hold its whole
// expansion.
func TestOneCallContentLimit(t *testing.T) {
	opts := &EncryptOptions{Passwords: [][]byte{[]byte("x")}, Compression: packet.ZLIB}
	msg, err := EncryptBytes(make([]byte, 1<<20), nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	small := passwords("x")
	small.Policy = policy.Standard()
	small.Policy.Limits.MaxContentSize = 1 << 16
	if content, _, err := DecryptBytes(msg, nil, small); !errors.Is(err, onecrypto.ErrLimit) || content != nil {
		t.Errorf("DecryptBytes: %d octets, %v", len(content), err)
	}
	// Streaming holds nothing and is not bounded by it.
	if _, err := Decrypt(io.Discard, bytes.NewReader(msg), nil, small); err != nil {
		t.Error(err)
	}
	o := options(t, "gpg-ed25519.pub.asc")
	o.Policy = policy.Standard()
	o.Policy.Limits.MaxContentSize = 8
	if content, _, err := VerifyBytes(read(t, "gpg-ed25519-compressed-zlib.inline.pgp"), o); !errors.Is(err, onecrypto.ErrLimit) || content != nil {
		t.Errorf("VerifyBytes: %d octets, %v", len(content), err)
	}
}

func TestKeyState(t *testing.T) {
	content := read(t, "binary")
	for _, v := range []string{"v4", "v6"} {
		for _, n := range []string{"compromised", "expired", "retired", "superseded", "subkey-revoked"} {
			name := "sq-" + v + "-" + n
			o := options(t, name+".pub.asc")
			for _, when := range []string{"before", "after"} {
				r, err := detached(read(t, name+"-"+when+".binary.sig"), content, o)
				if r == nil {
					t.Fatal(name, err)
				}
				// A compromised key is void at any time.
				want := StatusKeyNotValid
				if when == "before" && n != "compromised" {
					want = StatusValid
				}
				if got := r.Signatures[0].Status; got != want {
					t.Errorf("%s %s: %v, want %v (%v)", name, when, got, want, err)
				}
			}
		}
	}
}

func TestUnsignedIsNotVerified(t *testing.T) {
	// A literal data packet alone.
	out, _, err := VerifyBytes([]byte{0xcb, 0x08, 'b', 0, 0, 0, 0, 0, 'h', 'i'}, options(t, "a3-v6-cert.asc"))
	if !errors.Is(err, ErrNoSignatures) || out != nil {
		t.Fatal(err)
	}
}

func TestWriteCertificate(t *testing.T) {
	c := ring(t, "gpg-ed25519.pub.asc")[0]
	var b bytes.Buffer
	if _, err := c.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	again, err := ParseCertificates(b.Bytes(), policy.Limits{})
	if err != nil || !bytes.Equal(again[0].Fingerprint(), c.Fingerprint()) {
		t.Fatal(err)
	}
	if p, err := c.WithoutSecrets(); err != nil || p.HasSecret() {
		t.Fatal(err)
	}
}

func FuzzReadCertificates(f *testing.F) {
	for _, n := range []string{"a3-v6-cert.asc", "gpg-rsa3072.pub.asc", "sq-v4-subkey-revoked.pub.asc",
		"pq/a1.pub.asc", "pq/a7.sec.asc", "pq/ky1024_bp384.sec.asc"} {
		f.Add(read(f, n))
	}
	// Subkeys with bindings that do not check.
	c := publicOf(f, newCertificate(f, Curve25519))
	f.Add(packetOctets(f, c.packets, flood(c, c.Subkeys[0], 3)))
	p := policy.Standard()
	p.Limits = policy.Limits{MaxPackets: 200, MaxContentSize: 1 << 16, MaxPacketSize: 1 << 16}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseCertificates(data, p.Limits)
		if err != nil {
			return
		}
		for _, c := range r[:min(len(r), 4)] {
			c.Primary.State(testTime, p)
			c.EncryptionKeys(testTime, p)
			c.SigningKey(testTime, p)
			if _, err := c.WriteTo(new(bytes.Buffer)); err != nil {
				t.Fatal("accepted certificate does not write:", err)
			}
		}
	})
}

func FuzzVerify(f *testing.F) {
	for _, n := range []string{"a6-cleartext.asc", "a7-inline.asc", "gpg-ed25519.inline.pgp", "gpg-ed25519.binary.sig", "gpg-ed25519-compressed-zlib.inline.pgp"} {
		f.Add(read(f, n))
	}
	o := options(f, "gpg-ed25519.pub.asc")
	o.Policy = policy.Standard()
	o.Policy.Limits = policy.Limits{MaxContentSize: 1 << 16, MaxDecompressedSize: 1 << 16, MaxMessageOverhead: 1 << 16}
	f.Fuzz(func(t *testing.T, data []byte) {
		if out, _, err := VerifyBytes(data, o); err != nil && out != nil {
			t.Fatal("content with an error")
		}
		detached(data, []byte("content"), o)
		VerifyCleartext(new(bytes.Buffer), bytes.NewReader(data), o)
	})
}

// The signer's certificate is as much a stranger's as the message.
func FuzzVerifySigner(f *testing.F) {
	hostile, signed := revokedWithLongKey(f)
	f.Add(hostile, signed)
	c := newCertificate(f, Curve25519)
	msg, err := SignBytes([]byte("x"), []Signer{{Certificate: c}}, nil)
	if err != nil {
		f.Fatal(err)
	}
	public := publicOf(f, c)
	f.Add(packetOctets(f, public.packets), msg)
	p := policy.Standard()
	p.Limits = policy.Limits{MaxPackets: 200, MaxContentSize: 1 << 16, MaxPacketSize: 1 << 17,
		MaxDecompressedSize: 1 << 16, MaxMessageOverhead: 1 << 16}
	f.Fuzz(func(t *testing.T, cert, msg []byte) {
		ring, err := ParseCertificates(cert, p.Limits)
		if err != nil {
			return
		}
		ring = ring[:min(len(ring), 4)]
		if out, _, err := VerifyBytes(msg, &VerifyOptions{Signers: ring, Policy: p}); err != nil && out != nil {
			t.Fatal("content with an error")
		}
	})
}

func TestMD5Refused(t *testing.T) {
	r, err := detached(read(t, "gpg-rsa3072-md5.binary.sig"), read(t, "binary"), options(t, "gpg-rsa3072.pub.asc"))
	if !errors.Is(err, onecrypto.ErrPolicy) || r.Signatures[0].Status != StatusRejected {
		t.Error(err)
	}
}
