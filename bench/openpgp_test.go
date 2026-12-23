package bench

import (
	"bytes"
	"crypto"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"testing"

	pm "github.com/ProtonMail/go-crypto/openpgp"
	pmpacket "github.com/ProtonMail/go-crypto/openpgp/packet"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// pgpKey is one secret key, loaded by both libraries.
type pgpKey struct {
	name   string
	ours   openpgp.Keyring
	theirs pm.EntityList
}

func newPGPKey(name string, typ openpgp.KeyType) pgpKey {
	cert := must(openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Bench <bench@example.org>"}, Version: 4, Type: typ}))
	armored := must(cert.ArmoredSecret())
	return pgpKey{
		name:   name,
		ours:   must(openpgp.ParseCertificates(armored, policy.Limits{})),
		theirs: must(pm.ReadArmoredKeyRing(bytes.NewReader(armored))),
	}
}

var pgpKeys = sync.OnceValue(func() []pgpKey {
	return []pgpKey{newPGPKey("curve25519", openpgp.Curve25519), newPGPKey("rsa3072", openpgp.RSA3072)}
})

// The formats of encrypted data: CFB with a modification detection code and
// AEAD with OCB, both of RFC 9580 5.13. Our default is the second when the
// recipient reads it and ProtonMail's is the first, so each is asked for by
// name. AES-256, SHA-256 and no compression are stated on both sides.
var pgpFormats = []string{"seipd1", "seipd2"}

func pmConfig(format string) *pmpacket.Config {
	config := &pmpacket.Config{
		DefaultHash:            crypto.SHA256,
		DefaultCipher:          pmpacket.CipherAES256,
		DefaultCompressionAlgo: pmpacket.CompressionNone,
	}
	if format == "seipd2" {
		// Chunks of the size ours writes.
		config.AEADConfig = &pmpacket.AEADConfig{DefaultMode: pmpacket.AEADModeOCB, ChunkSize: aeadChunk}
	}
	return config
}

const aeadChunk = 1 << 16

func (k pgpKey) encryptOurs(format string) func(io.Writer, io.Reader) error {
	options := &openpgp.EncryptOptions{Cipher: packet.AES256, Compression: packet.Uncompressed, Format: openpgp.FormatSEIPD1}
	if format == "seipd2" {
		options.Format, options.AEAD = openpgp.FormatSEIPD2, packet.OCB
	}
	return func(dst io.Writer, src io.Reader) error { return openpgp.Encrypt(dst, src, k.ours, options) }
}

func (k pgpKey) encryptTheirs(format string) func(io.Writer, io.Reader) error {
	return func(dst io.Writer, src io.Reader) error {
		w, err := pm.Encrypt(dst, k.theirs, nil, &pm.FileHints{IsBinary: true}, pmConfig(format))
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, src); err != nil {
			return err
		}
		return w.Close()
	}
}

func (k pgpKey) decryptOurs(dst io.Writer, msg []byte) error {
	_, err := openpgp.Decrypt(dst, bytes.NewReader(msg), k.ours, nil)
	return err
}

// ProtonMail reports a failed integrity check from the body reader, so the body
// has to be read to its end.
func (k pgpKey) decryptTheirs(dst io.Writer, msg []byte) error {
	md, err := pm.ReadMessage(bytes.NewReader(msg), k.theirs, nil, pmConfig("seipd1"))
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, md.UnverifiedBody)
	return err
}

func (k pgpKey) signOurs(src io.Reader) ([]byte, error) {
	var sig bytes.Buffer
	err := openpgp.SignDetached(&sig, src, []openpgp.Signer{{Certificate: k.ours[0]}}, nil)
	return sig.Bytes(), err
}

func (k pgpKey) signTheirs(src io.Reader) ([]byte, error) {
	var sig bytes.Buffer
	err := pm.DetachSign(&sig, k.theirs[0], src, pmConfig("seipd1"))
	return sig.Bytes(), err
}

func (k pgpKey) verifyOurs(sig []byte, src io.Reader) error {
	_, err := openpgp.VerifyDetached(bytes.NewReader(sig), src, &openpgp.VerifyOptions{Signers: k.ours})
	return err
}

func (k pgpKey) verifyTheirs(sig []byte, src io.Reader) error {
	_, err := pm.CheckDetachedSignature(k.theirs, src, bytes.NewReader(sig), pmConfig("seipd1"))
	return err
}

// protection describes how a message's content is protected, to show that the
// two writers do the same work.
func protection(t *testing.T, msg []byte) string {
	t.Helper()
	packets, err := packet.Parse(msg, policy.Limits{})
	ok(t, "parse", err)
	for _, p := range packets {
		if e, isData := p.Packet.(*packet.Encrypted); isData {
			return fmt.Sprintf("tag %d version %d cipher %d aead %d", e.Tag(), e.Version, e.Cipher, e.AEAD) + fmt.Sprintf(" chunk %d", e.ChunkSize)
		}
	}
	t.Fatal("no encrypted data")
	return ""
}

func TestOpenPGP(t *testing.T) {
	plain := data(3<<20 + 7)
	for _, k := range pgpKeys() {
		for _, format := range pgpFormats {
			var forms []string
			for _, enc := range []func(io.Writer, io.Reader) error{k.encryptOurs(format), k.encryptTheirs(format)} {
				var msg bytes.Buffer
				ok(t, k.name+" encrypt", enc(&msg, bytes.NewReader(plain)))
				forms = append(forms, protection(t, msg.Bytes()))
				for _, dec := range []func(io.Writer, []byte) error{k.decryptOurs, k.decryptTheirs} {
					var got bytes.Buffer
					ok(t, k.name+" decrypt", dec(&got, msg.Bytes()))
					same(t, k.name, got.Bytes(), plain)
				}
			}
			if forms[0] != forms[1] {
				t.Fatalf("%s %s: ours writes %s, ProtonMail %s", k.name, format, forms[0], forms[1])
			}
		}
		for _, sign := range []func(io.Reader) ([]byte, error){k.signOurs, k.signTheirs} {
			sig, err := sign(bytes.NewReader(plain))
			ok(t, k.name+" sign", err)
			ok(t, k.name+" our verify", k.verifyOurs(sig, bytes.NewReader(plain)))
			ok(t, k.name+" their verify", k.verifyTheirs(sig, bytes.NewReader(plain)))
		}
	}
}

func benchPGP(b *testing.B, k pgpKey, n int, src func() io.Reader) {
	name := k.name + "-"
	size := "-" + sizeName(n)
	sig := sync.OnceValue(func() []byte { return must(k.signOurs(src())) })
	versus(b, name+"sign"+size, n,
		side{ours, func() error { _, err := k.signOurs(src()); return err }},
		side{"protonmail", func() error { _, err := k.signTheirs(src()); return err }},
	)
	// The signature is made when a verification row first needs it, outside the
	// timed loop.
	for _, v := range []struct {
		name   string
		verify func([]byte, io.Reader) error
	}{{ours, k.verifyOurs}, {"protonmail", k.verifyTheirs}} {
		b.Run(name+"verify"+size+"/"+v.name, func(b *testing.B) {
			signature := sig()
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for b.Loop() {
				if err := v.verify(signature, src()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	for _, format := range pgpFormats {
		name := k.name + "-" + format + "-"
		encryptOurs, encryptTheirs := k.encryptOurs(format), k.encryptTheirs(format)
		versus(b, name+"encrypt"+size, n,
			side{ours, func() error { return encryptOurs(io.Discard, src()) }},
			side{"protonmail", func() error { return encryptTheirs(io.Discard, src()) }},
		)
		// Both decrypt the same message, so that neither gains from its own framing.
		message := sync.OnceValue(func() []byte {
			var msg bytes.Buffer
			msg.Grow(n + n>>10 + 4096)
			check(encryptOurs(&msg, src()))
			return msg.Bytes()
		})
		for _, s := range []struct {
			name string
			dec  func(io.Writer, []byte) error
		}{{ours, k.decryptOurs}, {"protonmail", k.decryptTheirs}} {
			b.Run(name+"decrypt"+size+"/"+s.name, func(b *testing.B) {
				msg := message()
				b.SetBytes(int64(n))
				b.ReportAllocs()
				for b.Loop() {
					if err := s.dec(io.Discard, msg); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkOpenPGP(b *testing.B) {
	for _, k := range pgpKeys() {
		plain := data(4 << 10)
		benchPGP(b, k, len(plain), func() io.Reader { return bytes.NewReader(plain) })
	}
}

// largeSize is 1 GiB unless ONECRYPTO_BENCH_LARGE gives a number of bytes.
func largeSize() int {
	if v := os.Getenv("ONECRYPTO_BENCH_LARGE"); v != "" {
		return must(strconv.Atoi(v))
	}
	return 1 << 30
}

// Only one key type: at this size the public-key operation does not show.
func BenchmarkOpenPGPLarge(b *testing.B) {
	n := largeSize()
	benchPGP(b, pgpKeys()[0], n, func() io.Reader { return stream(n) })
}
