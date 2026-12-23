package cms_test

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"runtime"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// contentInfo wraps a SEQUENCE of the fields f writes.
func contentInfo(t testing.TB, oid asn1.ObjectIdentifier, f func(*der.Builder)) []byte {
	t.Helper()
	return encode(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(oid)
			b.Explicit(0, func(b *der.Builder) { b.Sequence(f) })
		})
	})
}

// body returns the fields of the structure inside a ContentInfo.
func body(t testing.TB, msg []byte) [][]byte {
	t.Helper()
	inner, err := children(t, msg)[1].Explicit()
	if err != nil {
		t.Fatal(err)
	}
	return raws(children(t, inner.Raw))
}

// transportedCBC is an EnvelopedData with one PKCS #1 v1.5 recipient, the
// certificate of key, and AES-256-CBC content.
func transportedCBC(t testing.TB, key cms.RecipientKey, encrypted, iv, ct []byte) []byte {
	return contentInfo(t, cms.OIDEnvelopedData, func(b *der.Builder) {
		b.Int64(0)
		b.Set(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Int64(0)
				b.Sequence(func(b *der.Builder) {
					b.Raw(key.Certificate.RawIssuer)
					b.BigInt(key.Certificate.SerialNumber)
				})
				b.Sequence(func(b *der.Builder) {
					b.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1})
					b.Null()
				})
				b.OctetString(encrypted)
			})
		})
		b.Sequence(func(b *der.Builder) {
			b.OID(cms.OIDData)
			b.Sequence(func(b *der.Builder) {
				b.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42})
				b.OctetString(iv)
			})
			b.Primitive(der.ClassContext, 0, ct)
		})
	})
}

// A ciphertext shorter than the modulus is the same integer to RSA. It must
// not open even when its padding is right: the stand-in for wrong padding
// would differ from that of the full form, which shows which is which.
func TestPKCS1v15ShortenedCiphertext(t *testing.T) {
	key := recipientKey(t, "rsa")
	priv := key.Key.(*rsa.PrivateKey)
	cek := make([]byte, 32)
	rand.Read(cek)
	var encrypted []byte
	for encrypted == nil || encrypted[0] != 0 {
		var err error
		if encrypted, err = rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, cek); err != nil {
			t.Fatal(err)
		}
	}
	// A block of content and its padding.
	plain := []byte("sixteen octets!!")
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	ct := append(bytes.Clone(plain), bytes.Repeat([]byte{16}, 16)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, ct)
	remote := key
	remote.Key = failingDecrypter{priv}
	for _, k := range []cms.RecipientKey{key, remote} {
		if _, isLocal := k.Key.(*rsa.PrivateKey); isLocal {
			got, _, err := cms.DecryptBytes(transportedCBC(t, k, encrypted, iv, ct), []cms.RecipientKey{k}, cbc)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatal("full length:", err)
			}
		}
		got, _, err := cms.DecryptBytes(transportedCBC(t, k, encrypted[1:], iv, ct), []cms.RecipientKey{k}, cbc)
		if bytes.Equal(got, plain) || err != nil && !errors.Is(err, onecrypto.ErrDecryption) {
			t.Error("shortened ciphertext:", err)
		}
	}
}

// The stand-in for a key held elsewhere comes from the caller's secret, so
// that it can be the same in every process.
func TestPKCS1v15StandInSecret(t *testing.T) {
	key := recipientKey(t, "rsa")
	priv := key.Key.(*rsa.PrivateKey)
	key.Key = failingDecrypter{priv}
	key.StandInSecret = bytes.Repeat([]byte{1}, 32)
	bad := make([]byte, priv.Size())
	rand.Read(bad[1:])
	iv, ct := make([]byte, 16), make([]byte, 16)
	var msg, plain []byte
	for i := 0; i < 8000 && msg == nil; i++ {
		rand.Read(ct)
		m := transportedCBC(t, key, bad, iv, ct)
		if got, _, err := cms.DecryptBytes(m, []cms.RecipientKey{key}, cbc); err == nil {
			msg, plain = m, got
		}
	}
	if msg == nil {
		t.Fatal("no message ever decrypted")
	}
	again := key
	again.StandInSecret = bytes.Clone(key.StandInSecret)
	if got, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{again}, cbc); err != nil || !bytes.Equal(got, plain) {
		t.Error("the same secret:", err)
	}
	again.StandInSecret = bytes.Repeat([]byte{2}, 32)
	if got, _, _ := cms.DecryptBytes(msg, []cms.RecipientKey{again}, cbc); bytes.Equal(got, plain) {
		t.Error("the stand-in does not depend on the secret")
	}
	again.StandInSecret = []byte("short")
	// An *rsa.PrivateKey has a secret of its own: the field is ignored.
	local := again
	local.Key = priv
	if _, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{local}, cbc); errors.Is(err, onecrypto.ErrFormat) {
		t.Error("short secret with a local key:", err)
	}
	if _, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{again}, cbc); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("short secret:", err)
	}
}

// An extended key usage that was not read is not reported as passed.
func TestUnreadExtendedKeyUsage(t *testing.T) {
	bp, err := pkix.ParseCertificate(read(t, "curves/bp256.cer"), nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := curveKey(t, "bp256").(crypto.Signer)
	eku, err := pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: bp.Subject, PublicKey: bp.PublicKey, Extensions: pkix.Extensions{eku},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, nil, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cms.SignBytes([]byte("x"), []cms.Signer{{PKIXCertificate: c, Key: signer}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, res, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}})
	if err != nil {
		t.Fatal(err)
	}
	if got := checkStatus(res.Signers[0], "key-usage"); got != cms.CheckUnsupported {
		t.Error("key-usage:", got)
	}
}

// checkStatus is how a rule came out for r, or 255 when it has no entry.
func checkStatus(r *cms.SignerResult, rule string) cms.CheckStatus {
	for _, c := range r.Checks {
		if c.Rule == rule {
			return c.Status
		}
	}
	return 255
}

// A PKCS #1 v1.5 message with CBC content must behave the same each time it is
// decrypted, whether or not its padding is right: otherwise sending one that
// happened to decrypt a second time tells the two apart.
func TestPKCS1v15StandInIsStable(t *testing.T) {
	key := recipientKey(t, "rsa")
	priv := key.Key.(*rsa.PrivateKey)
	cek := make([]byte, 32)
	rand.Read(cek)
	good, err := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, cek)
	if err != nil {
		t.Fatal(err)
	}
	bad := make([]byte, len(good))
	rand.Read(bad[1:])
	remote := key
	remote.Key = failingDecrypter{priv}

	build := func(encrypted []byte) []byte {
		iv, ct := make([]byte, 16), make([]byte, 16)
		rand.Read(iv)
		rand.Read(ct)
		return transportedCBC(t, key, encrypted, iv, ct)
	}
	for _, c := range []struct {
		name      string
		key       cms.RecipientKey
		encrypted []byte
	}{
		{"right padding", key, good},
		{"wrong padding", key, bad},
		{"decrypter that reports wrong padding", remote, bad},
	} {
		keys := []cms.RecipientKey{c.key}
		// One message in about 256 ends in valid padding.
		var msg, plain []byte
		for i := 0; i < 8000 && msg == nil; i++ {
			m := build(c.encrypted)
			if got, _, err := cms.DecryptBytes(m, keys, cbc); err == nil {
				msg, plain = m, got
			}
		}
		if msg == nil {
			t.Fatal(c.name, ": no message ever decrypted")
		}
		for range 4 {
			got, _, err := cms.DecryptBytes(msg, keys, cbc)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatal(c.name, ": the same message behaved differently:", err)
			}
		}
	}
}

func TestStrippedAuthenticatedAttributes(t *testing.T) {
	kek := testKEK[:32]
	to := []cms.Recipient{{KEK: kek, KeyID: testKEKID}}
	keys := []cms.RecipientKey{{KEK: kek}}
	msg, err := cms.AuthenticateBytes([]byte("pay alice 10"), to, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := body(t, msg) // version, recipients, MAC, digest, content, attributes, tag
	attrs := bytes.Clone(f[5])
	attrs[0] = 0x31
	for _, detached := range []bool{false, true} {
		forged := contentInfo(t, cms.OIDAuthenticatedData, func(b *der.Builder) {
			b.Raw(f[0])
			b.Raw(f[1])
			b.Raw(f[2])
			b.Raw(encapsulated(attrs, detached))
			b.Raw(f[6])
		})
		if detached {
			_, err = cms.VerifyAuthenticatedDetached(bytes.NewReader(forged), bytes.NewReader(attrs), keys, nil)
		} else {
			_, err = cms.VerifyAuthenticated(io.Discard, bytes.NewReader(forged), keys, nil)
		}
		if !errors.Is(err, onecrypto.ErrTampered) {
			t.Error("detached", detached, ":", err)
		}
	}
	_, err = cms.AuthenticateBytes(attrs, to, &cms.AuthenticateOptions{NoAuthAttributes: true})
	if !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("writing attributes as bare content:", err)
	}
}

// A signature the victim made directly over some octets is moved into a
// countersignature, under a made-up signer whose signature value is those
// octets.
func TestCountersignatureTransplant(t *testing.T) {
	victim, other := identities()["p256"], identities()["rsa"]
	host, err := cms.SignBytes([]byte("attacker content"), []cms.Signer{other.signer()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hf := body(t, host) // version, digests, content, certificates, signers
	hs := raws(children(t, raws(children(t, hf[len(hf)-1]))[0]))

	// forge returns the message, given a SignerInfo of the victim and what its
	// signature covers.
	forge := func(victimInfo []byte, covered []byte) []byte {
		var fields [][]byte
		for _, f := range children(t, victimInfo) {
			if !f.IsContext(0) || f.Tag != 0 || !f.Constructed {
				fields = append(fields, f.Raw)
			}
		}
		return contentInfo(t, cms.OIDSignedData, func(b *der.Builder) {
			b.Raw(hf[0])
			b.Raw(hf[1])
			b.Raw(hf[2])
			b.Constructed(der.ClassContext, 0, func(b *der.Builder) {
				b.Raw(other.cert.Raw)
				b.Raw(victim.cert.Raw)
			})
			b.Set(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					for _, f := range hs[:5] {
						b.Raw(f)
					}
					b.OctetString(covered)
					b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
						b.Sequence(func(b *der.Builder) {
							b.OID(cms.OIDAttributeCountersignature)
							b.Set(func(b *der.Builder) {
								b.Sequence(func(b *der.Builder) {
									for _, f := range fields {
										b.Raw(f)
									}
								})
							})
						})
					})
				})
			})
		})
	}
	info := func(msg []byte) []byte {
		f := body(t, msg)
		return raws(children(t, f[len(f)-1]))[0]
	}

	ordinary, err := cms.SignBytes([]byte("the victim's letter"), []cms.Signer{victim.signer()}, &cms.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.ParseSignedData(ordinary, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	attrs := sd.Signers[0].SignedAttributesDER()

	bare := victim.signer()
	bare.NoSignedAttributes = true
	letter := []byte("not a signature at all")
	direct, err := cms.SignBytes(letter, []cms.Signer{bare}, &cms.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}

	opts := &cms.VerifyOptions{Roots: []*x509.Certificate{victim.cert, other.cert}}
	// Neither under trust nor without it is any of them good.
	for _, o := range []*cms.VerifyOptions{opts, sigOnly} {
		res, _ := cms.Verify(io.Discard, bytes.NewReader(forge(info(direct), letter)), o)
		if res == nil {
			t.Fatal("no result")
		}
		parent := res.Signers[0]
		for _, r := range []*cms.SignerResult{parent, parent.Countersignatures[0]} {
			if got := checkStatus(r, "countersignatures"); got != cms.CheckFailed {
				t.Error("countersignatures check:", got)
			}
		}
		if parent.Countersignatures[0].SignatureValid {
			t.Error("a countersignature over a failed signer is valid")
		}
	}
	counter := func(msg []byte) *cms.SignerResult {
		res, err := cms.Verify(io.Discard, bytes.NewReader(msg), opts)
		if res == nil || err == nil {
			t.Fatal(err)
		}
		return res.Signers[0].Countersignatures[0]
	}
	// The signed attributes of another signature.
	c := counter(forge(info(ordinary), attrs))
	if c.SignatureValid || c.Trusted() || rule(c.SignatureError) != "stripped-attributes" {
		t.Error("attributes:", c.SignatureValid, c.Trusted(), c.SignatureError)
	}
	// Any other octets: they were signed, but over a signer that does not
	// verify this counts for nothing.
	c = counter(forge(info(direct), letter))
	if c.SignatureValid || rule(c.SignatureError) != "countersignatures" || c.Trusted() || c.Chain == cms.ChainTrusted {
		t.Error("direct signature:", c.SignatureValid, c.Trusted(), c.Chain)
	}

	// Countersigning such a value without attributes would sign them.
	_, err = cms.Countersign(forge(info(ordinary), attrs), 0, bare, nil)
	if !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("countersigning attributes:", err)
	}
}

// The content type of an AuthEnvelopedData is outside the tag (RFC 5083 2.1).
func TestRelabelledContentType(t *testing.T) {
	kek := testKEK[:32]
	for _, cipher := range []policy.Algorithm{policy.AES256GCM, policy.AES256CCM} {
		msg, err := cms.EncryptBytes([]byte("MIME entity"), []cms.Recipient{{KEK: kek, KeyID: testKEKID}}, &cms.EncryptOptions{Cipher: cipher})
		if err != nil {
			t.Fatal(err)
		}
		data := oidValue(cms.OIDData)
		i := bytes.Index(msg, data)
		msg[i+len(data)-1] = 2 // id-signedData
		got, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{KEK: kek}}, cbc)
		if got != nil || err != onecrypto.ErrDecryption {
			t.Error(cipher, ":", err)
		}
	}
}

// A count limit applies before the list is taken apart.
func TestCountLimitsAllocateLittle(t *testing.T) {
	nulls := bytes.Repeat([]byte{5, 0}, 1_000_000)
	empty := func(*der.Builder) {}
	fill := func(b *der.Builder) { b.Raw(nulls) }
	for name, f := range map[string][3]func(*der.Builder){
		"digest algorithms": {fill, empty, empty},
		"certificates":      {empty, fill, empty},
		"signers":           {empty, empty, fill},
	} {
		msg := contentInfo(t, cms.OIDSignedData, func(b *der.Builder) {
			b.Int64(1)
			b.Constructed(der.ClassUniversal, der.TagSet, f[0])
			b.Sequence(func(b *der.Builder) { b.OID(cms.OIDData) })
			b.Constructed(der.ClassContext, 0, f[1])
			b.Constructed(der.ClassUniversal, der.TagSet, f[2])
		})
		for how, read := range map[string]func() error{
			"parse":  func() error { _, err := cms.ParseSignedData(msg, policy.Limits{}); return err },
			"stream": func() error { _, err := cms.Verify(io.Discard, bytes.NewReader(msg), nil); return err },
		} {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := read()
			runtime.ReadMemStats(&after)
			if !errors.Is(err, onecrypto.ErrLimit) {
				t.Error(name, how, ":", err)
			}
			if n := after.TotalAlloc - before.TotalAlloc; n > 32<<20 {
				t.Error(name, how, ": allocated", n>>20, "MiB")
			}
		}
	}
}

// PKCS #1 v1.5 key transport is written when asked for by name, and only then.
func TestEncryptPKCS1v15(t *testing.T) {
	key := recipientKey(t, "rsa")
	for _, asked := range []bool{false, true} {
		msg, err := cms.EncryptBytes([]byte("x"), []cms.Recipient{{Certificate: key.Certificate, PKCS1v15: asked}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// RefusePKCS1v15 tells which was written.
		_, _, err = cms.DecryptBytes(msg, []cms.RecipientKey{key}, &cms.DecryptOptions{RefusePKCS1v15: true})
		if errors.Is(err, onecrypto.ErrPolicy) != asked {
			t.Error("asked", asked, err)
		}
		if got, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{key}, cbc); err != nil || string(got) != "x" {
			t.Error("asked", asked, err)
		}
	}
}
