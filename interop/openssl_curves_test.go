package interop

import (
	"bytes"
	"crypto"
	"crypto/rand"
	_ "crypto/sha256"
	"crypto/sha3"
	_ "crypto/sha512"
	"encoding/asn1"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/x448"
)

// openssl runs the openssl tool in dir, which holds its files.
type openssl struct {
	t   *testing.T
	dir string
}

func newOpenSSL(t *testing.T) openssl {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl tool")
	}
	return openssl{t, t.TempDir()}
}

func (o openssl) run(args ...string) []byte {
	o.t.Helper()
	cmd := exec.Command("openssl", args...)
	cmd.Dir = o.dir
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		o.t.Fatalf("openssl %s: %v: %s", strings.Join(args, " "), err, errOut.String())
	}
	return out.Bytes()
}

func (o openssl) write(name string, data []byte) {
	o.t.Helper()
	if err := os.WriteFile(filepath.Join(o.dir, name), data, 0o600); err != nil {
		o.t.Fatal(err)
	}
}

func (o openssl) read(name string) []byte {
	o.t.Helper()
	data, err := os.ReadFile(filepath.Join(o.dir, name))
	if err != nil {
		o.t.Fatal(err)
	}
	return data
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// The encodings of RFC 8410 up to the key.
var (
	ed448Private = unhex("3047020100300506032b6571043b0439")
	ed448Public  = unhex("3043300506032b6571033a00")
	x448Private  = unhex("3046020100300506032b656f043a0438")
	x448Public   = unhex("3042300506032b656f033900")
)

func cut(t *testing.T, der, prefix []byte) []byte {
	t.Helper()
	key, ok := bytes.CutPrefix(der, prefix)
	if !ok {
		t.Fatalf("unexpected encoding %x", der)
	}
	return key
}

func concat(a, b []byte) []byte { return append(bytes.Clone(a), b...) }

func TestOpenSSLEd448(t *testing.T) {
	o := newOpenSSL(t)
	for n := range 12 {
		message := make([]byte, 1+n*37)
		rand.Read(message)
		o.write("message", message)

		// The key and the signature of OpenSSL.
		o.run("genpkey", "-algorithm", "ed448", "-outform", "DER", "-out", "theirs")
		priv := ed448.NewKeyFromSeed(cut(t, o.read("theirs"), ed448Private))
		public := o.run("pkey", "-inform", "DER", "-in", "theirs", "-pubout", "-outform", "DER")
		pub := ed448.PublicKey(cut(t, public, ed448Public))
		if !pub.Equal(priv.Public()) {
			t.Fatal("public keys differ")
		}
		o.write("public", public)
		for _, v := range []struct {
			opts *ed448.Options
			args []string
		}{
			{nil, nil},
			{&ed448.Options{Context: "interop"}, []string{"-pkeyopt", "context-string:interop"}},
			{&ed448.Options{Prehashed: true}, []string{"-pkeyopt", "instance:Ed448ph"}},
		} {
			signed := message
			if v.opts != nil && v.opts.Prehashed {
				signed = sha3.SumSHAKE256(message, ed448.PreHashSize)
			}
			o.run(append([]string{"pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", "theirs", "-in", "message", "-out", "signature"}, v.args...)...)
			theirs := o.read("signature")
			if err := ed448.VerifyWithOptions(pub, signed, theirs, v.opts); err != nil {
				t.Fatal(v.args, err)
			}
			ours, err := priv.Sign(nil, signed, v.opts)
			if err != nil || !bytes.Equal(ours, theirs) {
				t.Fatal(v.args, "signatures differ", err)
			}
		}

		// Our key and signature.
		ourPub, ourPriv, err := ed448.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		o.write("public", concat(ed448Public, ourPub))
		o.write("signature", ed448.Sign(ourPriv, message))
		o.run("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", "public", "-in", "message", "-sigfile", "signature")
	}
}

func TestOpenSSLX448(t *testing.T) {
	o := newOpenSSL(t)
	for range 20 {
		o.run("genpkey", "-algorithm", "x448", "-outform", "DER", "-out", "theirs")
		theirPublic := cut(t, o.run("pkey", "-inform", "DER", "-in", "theirs", "-pubout", "-outform", "DER"), x448Public)
		their, err := x448.NewPrivateKey(cut(t, o.read("theirs"), x448Private))
		if err != nil || !bytes.Equal(their.PublicKey().Bytes(), theirPublic) {
			t.Fatal("public keys differ", err)
		}
		ours, err := x448.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		o.write("public", concat(x448Public, ours.PublicKey().Bytes()))
		want := o.run("pkeyutl", "-derive", "-keyform", "DER", "-inkey", "theirs", "-peerform", "DER", "-peerkey", "public")
		if got, err := ours.SharedSecret(theirPublic); err != nil || !bytes.Equal(got, want) {
			t.Fatal("shared secrets differ", err)
		}
		// And with OpenSSL holding our private key.
		o.write("ours", concat(x448Private, ours.Bytes()))
		o.write("public", concat(x448Public, theirPublic))
		if got := o.run("pkeyutl", "-derive", "-keyform", "DER", "-inkey", "ours", "-peerform", "DER", "-peerkey", "public"); !bytes.Equal(got, want) {
			t.Fatal("OpenSSL reads our key differently")
		}
	}
}

// ecPrivateKey is RFC 5915.
type ecPrivateKey struct {
	Version    int
	PrivateKey []byte
	Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

func spki(t *testing.T, k *brainpool.PublicKey) []byte {
	t.Helper()
	curve, err := asn1.Marshal(k.Curve().OID())
	if err != nil {
		t.Fatal(err)
	}
	point := k.Bytes()
	der, err := asn1.Marshal(struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}
		PublicKey asn1.BitString
	}{
		struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}{asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, asn1.RawValue{FullBytes: curve}},
		asn1.BitString{Bytes: point, BitLength: 8 * len(point)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func publicKey(t *testing.T, der []byte) *brainpool.PublicKey {
	t.Helper()
	info, err := pkix.ParsePublicKeyInfo(der)
	if err != nil {
		t.Fatal(err)
	}
	k, err := info.Key()
	if err != nil {
		t.Fatal(err)
	}
	return k.(*brainpool.PublicKey)
}

func TestOpenSSLBrainpool(t *testing.T) {
	o := newOpenSSL(t)
	for _, c := range []struct {
		curve *brainpool.Curve
		hash  crypto.Hash
		name  string
	}{
		{brainpool.P256r1(), crypto.SHA256, "-sha256"},
		{brainpool.P384r1(), crypto.SHA384, "-sha384"},
		{brainpool.P512r1(), crypto.SHA512, "-sha512"},
	} {
		for n := range 20 {
			message := make([]byte, 1+n*11)
			rand.Read(message)
			o.write("message", message)
			h := c.hash.New()
			h.Write(message)
			digest := h.Sum(nil)

			// The key and the signature of OpenSSL.
			o.run("ecparam", "-name", c.curve.Name(), "-genkey", "-noout", "-outform", "DER", "-out", "theirs")
			var sec1 ecPrivateKey
			if _, err := asn1.Unmarshal(o.read("theirs"), &sec1); err != nil {
				t.Fatal(err)
			}
			d := append(make([]byte, c.curve.Size()-len(sec1.PrivateKey)), sec1.PrivateKey...)
			their, err := brainpool.NewPrivateKey(c.curve, d)
			if err != nil {
				t.Fatal(err)
			}
			theirPublic := publicKey(t, o.run("pkey", "-inform", "DER", "-in", "theirs", "-pubout", "-outform", "DER"))
			if !theirPublic.Equal(their.Public()) {
				t.Fatal("public keys differ")
			}
			o.run("dgst", c.name, "-keyform", "DER", "-sign", "theirs", "-out", "signature", "message")
			if !brainpool.VerifyASN1(theirPublic, digest, o.read("signature")) {
				t.Fatal("a signature of OpenSSL is refused")
			}

			// Our key and signatures, hedged and deterministic.
			ours, err := brainpool.GenerateKey(c.curve, nil)
			if err != nil {
				t.Fatal(err)
			}
			o.write("public", spki(t, ours.PublicKey()))
			for _, random := range []bool{true, false} {
				var signature []byte
				if random {
					signature, err = ours.Sign(rand.Reader, digest, c.hash)
				} else {
					signature, err = ours.Sign(nil, digest, c.hash)
				}
				if err != nil {
					t.Fatal(err)
				}
				o.write("signature", signature)
				o.run("dgst", c.name, "-keyform", "DER", "-verify", "public", "-signature", "signature", "message")
			}

			want := o.run("pkeyutl", "-derive", "-keyform", "DER", "-inkey", "theirs", "-peerform", "DER", "-peerkey", "public")
			if got, err := ours.ECDH(theirPublic); err != nil || !bytes.Equal(got, want) {
				t.Fatal("shared secrets differ", err)
			}
		}
	}
}
