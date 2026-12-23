package cms_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

func TestCCM(t *testing.T) {
	kek := cms.Recipient{KEK: testKEK, KeyID: []byte("k")}
	key := cms.RecipientKey{KEK: testKEK}
	content := bytes.Repeat([]byte("counter with CBC-MAC "), 5000)
	for _, cipher := range []policy.Algorithm{policy.AES128CCM, policy.AES192CCM, policy.AES256CCM} {
		o := &cms.EncryptOptions{Cipher: cipher}
		msg, err := cms.EncryptBytes(content, []cms.Recipient{kek}, o)
		if err != nil {
			t.Fatal(cipher, err)
		}
		if res := open(t, msg, content, key); !res.Authenticated || res.Cipher != cipher {
			t.Error(res.Cipher, res.Authenticated)
		}
		var stream bytes.Buffer
		if err := cms.Encrypt(&stream, bytes.NewReader(content), []cms.Recipient{kek}, o); err != nil {
			t.Fatal(err)
		}
		open(t, stream.Bytes(), content, key)

		// A changed tag (the last octets) or ciphertext releases nothing.
		for _, at := range []int{len(msg) - 1, len(msg) / 2} {
			bad := bytes.Clone(msg)
			bad[at] ^= 1
			var out bytes.Buffer
			_, err := cms.Decrypt(&out, bytes.NewReader(bad), []cms.RecipientKey{key}, &cms.DecryptOptions{AllowUnauthenticated: true, ReleaseUnverified: true})
			if !errors.Is(err, onecrypto.ErrDecryption) || out.Len() != 0 {
				t.Error(cipher, at, err, out.Len())
			}
		}
		small := policy.Standard()
		small.Limits.MaxContentSize = 100
		if _, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{key}, &cms.DecryptOptions{AllowUnauthenticated: true, Policy: small}); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error("decrypt limit:", err)
		}
		if _, err := cms.EncryptBytes(content, []cms.Recipient{kek}, &cms.EncryptOptions{Cipher: cipher, Policy: small}); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error("encrypt limit:", err)
		}
	}
}

func TestOAEPSHA1WhenAsked(t *testing.T) {
	k := recipientKey(t, "rsa")
	msg, err := cms.EncryptBytes([]byte("old reader"), []cms.Recipient{{Certificate: k.Certificate, OAEPHash: crypto.SHA1}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	open(t, msg, []byte("old reader"), k)
	opensslDecrypts(t, msg, []byte("old reader"), []string{"-inkey", "testdata/encrypted/rsa.key", "-keyform", "DER"})
	if d := policy.Standard().Check(policy.RSAOAEPSHA1, policy.UseEncrypt, time.Time{}); d.Verdict != policy.Flagged {
		t.Error(d)
	}
}

func TestSigningCertificateForms(t *testing.T) {
	id := identities()["p256"]
	for form, want := range map[cms.SigningCertificate]asn1.ObjectIdentifier{
		cms.SigningCertificateV2:   cms.OIDAttributeSigningCertificateV2,
		cms.SigningCertificateV1:   cms.OIDAttributeSigningCertificate,
		cms.SigningCertificateNone: nil,
	} {
		s := id.signer()
		s.SigningCertificate = form
		msg, err := cms.SignBytes([]byte("x"), []cms.Signer{s}, nil)
		if err != nil {
			t.Fatal(err)
		}
		si := verified(t, msg, []byte("x"), false, true).Signers[0].Signer
		for _, oid := range []asn1.ObjectIdentifier{cms.OIDAttributeSigningCertificate, cms.OIDAttributeSigningCertificateV2} {
			if _, ok := si.SignedAttribute(oid); ok != oid.Equal(want) {
				t.Error(form, oid, ok)
			}
		}
	}
	s := id.signer()
	s.SigningCertificate = 3
	if _, err := cms.SignBytes(nil, []cms.Signer{s}, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error(err)
	}
}

func TestSignDigest(t *testing.T) {
	content := []byte("held elsewhere")
	sum := sha256.Sum256(content)
	for _, name := range []string{"rsa", "p256", "ed25519"} {
		s := identities()[name].signer()
		h, _ := s.DigestAlgorithm()
		w := h.New()
		w.Write(content)
		msg, err := cms.SignDigest(h, w.Sum(nil), []cms.Signer{s}, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		isDER(t, msg)
		verified(t, msg, content, true, true)
	}
	s := identities()["p256"].signer()
	bare, other := s, s
	bare.NoSignedAttributes, other.Hash = true, crypto.SHA512
	for name, c := range map[string]struct {
		h      crypto.Hash
		digest []byte
		s      cms.Signer
		want   error
	}{
		"short":        {crypto.SHA256, sum[:20], s, onecrypto.ErrFormat},
		"other digest": {crypto.SHA256, sum[:], other, onecrypto.ErrFormat},
		"bare":         {crypto.SHA256, sum[:], bare, onecrypto.ErrFormat},
		"SHA-1":        {crypto.SHA1, sum[:20], s, onecrypto.ErrPolicy},
		"no algorithm": {0, sum[:], s, onecrypto.ErrFormat},
	} {
		if _, err := cms.SignDigest(c.h, c.digest, []cms.Signer{c.s}, nil); !errors.Is(err, c.want) {
			t.Error(name, err)
		}
	}
	// Keyless, then completed in DER.
	prepared, err := cms.PrepareDigest(crypto.SHA256, sum[:], []cms.Signer{{Certificate: s.Certificate}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := s.Key.Sign(rand.Reader, prepared.ToBeSigned()[0].Digest, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepared.CompleteBytes(content, [][]byte{signature}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("content with a detached message:", err)
	}
	msg, err := prepared.CompleteBytes(nil, [][]byte{signature})
	if err != nil {
		t.Fatal(err)
	}
	verified(t, msg, content, true, true)
}

func TestAugment(t *testing.T) {
	id, extra := identities()["p256"], identities()["p384"]
	content := []byte("kept as received")
	var streamed bytes.Buffer
	if err := cms.Sign(&streamed, bytes.NewReader(content), []cms.Signer{id.signer()}, nil); err != nil {
		t.Fatal(err)
	}
	before, err := cms.ParseSignedData(streamed.Bytes(), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) { b.Int64(1) })
	list, _ := b.Bytes() // stands for a CRL and an OCSP response: carried, not read
	type3 := asn1.ObjectIdentifier{1, 2, 3, 4}
	add := cms.Additions{
		UnsignedAttributes: []cms.Attribute{{Type: type3, Values: [][]byte{{5, 0}}}},
		Certificates:       append([]*x509.Certificate{extra.cert}, id.cert),
		CRLs:               [][]byte{list},
		OCSPResponses:      [][]byte{list},
	}
	msg, err := cms.Augment(streamed.Bytes(), add, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	after, err := cms.ParseSignedData(msg, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	verified(t, msg, content, false, false) // OpenSSL would read the stand-ins
	if after.Version != 5 || len(after.Certificates) != 2 || len(after.CRLs) != 2 {
		t.Error(after.Version, len(after.Certificates), len(after.CRLs))
	}
	if _, ok := after.Signers[0].UnsignedAttribute(type3); !ok {
		t.Error("attribute missing")
	}
	if !bytes.Equal(after.Signers[0].SignedAttributesDER(), before.Signers[0].SignedAttributesDER()) ||
		!bytes.Equal(after.Signers[0].Signature, before.Signers[0].Signature) {
		t.Error("the signed part changed")
	}
	for name, c := range map[string]struct {
		add    cms.Additions
		limits policy.Limits
		want   error
	}{
		"index":    {cms.Additions{SignerIndex: 1, UnsignedAttributes: add.UnsignedAttributes}, policy.Limits{}, onecrypto.ErrFormat},
		"reserved": {cms.Additions{UnsignedAttributes: []cms.Attribute{{Type: cms.OIDAttributeMessageDigest, Values: [][]byte{{5, 0}}}}}, policy.Limits{}, onecrypto.ErrFormat},
		"CRL":      {cms.Additions{CRLs: [][]byte{{5, 0}}}, policy.Limits{}, onecrypto.ErrFormat},
		"OCSP":     {cms.Additions{OCSPResponses: [][]byte{append(list, 0)}}, policy.Limits{}, onecrypto.ErrFormat},
		"count":    {cms.Additions{Certificates: []*x509.Certificate{extra.cert}}, policy.Limits{MaxCertificates: 1}, onecrypto.ErrLimit},
	} {
		if _, err := cms.Augment(streamed.Bytes(), c.add, c.limits); !errors.Is(err, c.want) {
			t.Error(name, err)
		}
	}
}

func TestCountersignatureDepth(t *testing.T) {
	id := identities()["p256"]
	base, err := cms.SignBytes([]byte("x"), []cms.Signer{id.signer()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	countersigned, err := cms.Countersign(base, 0, id.signer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.ParseSignedData(countersigned, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	values, _ := sd.Signers[0].UnsignedAttribute(cms.OIDAttributeCountersignature)
	// The countersignature, carrying a copy of itself as its own
	// countersignature.
	inner, err := der.Options{}.Decode(values[0])
	if err != nil {
		t.Fatal(err)
	}
	fields, err := inner.Children()
	if err != nil {
		t.Fatal(err)
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		for _, f := range fields {
			b.Raw(f.Raw)
		}
		b.SetOf(der.ClassContext, 1, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(cms.OIDAttributeCountersignature)
				b.Set(func(b *der.Builder) { b.Raw(values[0]) })
			})
		})
	})
	nested, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cms.Augment(base, cms.Additions{UnsignedAttributes: []cms.Attribute{
		{Type: cms.OIDAttributeCountersignature, Values: [][]byte{nested}},
	}}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for depth, limited := range map[int]bool{0: false, 1: true, 2: false} {
		p := policy.Standard()
		p.Limits.MaxCountersignatureDepth = depth
		_, res, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true, Policy: p})
		if err != nil {
			t.Fatal(err)
		}
		second := res.Signers[0].Countersignatures[0].Countersignatures[0]
		if errors.Is(second.SignatureError, onecrypto.ErrLimit) != limited {
			t.Error(depth, second.SignatureError)
		}
	}
}

func ExampleSignDigest() {
	id := identities()["p256"]
	digest := sha256.Sum256([]byte("content that stays where it is"))
	msg, err := cms.SignDigest(crypto.SHA256, digest[:], []cms.Signer{id.signer()}, nil)
	if err != nil {
		panic(err)
	}
	sd, err := cms.ParseSignedData(msg, policy.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Println(sd.Detached, len(sd.Signers))
	// Output: true 1
}

func ExamplePrepared_CompleteBytes() {
	id := identities()["p256"]
	content := []byte("signed somewhere else")
	prepared, err := cms.Prepare(bytes.NewReader(content), []cms.Signer{{Certificate: id.cert}}, nil)
	if err != nil {
		panic(err)
	}
	// The holder of the key signs the digest.
	signature, err := id.key.Sign(rand.Reader, prepared.ToBeSigned()[0].Digest, crypto.SHA256)
	if err != nil {
		panic(err)
	}
	msg, err := prepared.CompleteBytes(content, [][]byte{signature})
	if err != nil {
		panic(err)
	}
	got, _, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true})
	fmt.Println(string(got), err)
	// Output: signed somewhere else <nil>
}

func ExampleAugment() {
	id, issuer := identities()["p256"], identities()["p384"]
	msg, err := cms.SignBytes([]byte("keep me"), []cms.Signer{id.signer()}, nil)
	if err != nil {
		panic(err)
	}
	// Keep with the signature what verifying it later will need.
	msg, err = cms.Augment(msg, cms.Additions{Certificates: []*x509.Certificate{issuer.cert}}, policy.Limits{})
	if err != nil {
		panic(err)
	}
	_, res, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true})
	if err != nil {
		panic(err)
	}
	fmt.Println(len(res.Certificates), res.Signers[0].SignatureValid)
	// Output: 2 true
}

func FuzzAugment(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, msg []byte) {
		add := cms.Additions{UnsignedAttributes: []cms.Attribute{{Type: asn1.ObjectIdentifier{1, 2, 3}, Values: [][]byte{{5, 0}}}}}
		out, err := cms.Augment(msg, add, policy.Limits{MaxElements: 1 << 12})
		if err != nil {
			return
		}
		if _, err := cms.ParseSignedData(out, policy.Limits{}); err != nil {
			t.Fatal("the result does not parse:", err)
		}
	})
}

// The checks of a signer tell more than the first failure: here the content is
// changed and the signature over the attributes is still good.
func TestChecks(t *testing.T) {
	id := identities()["p256"]
	msg, err := cms.SignBytes([]byte("content"), []cms.Signer{id.signer()}, &cms.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := cms.VerifyDetached(bytes.NewReader(msg), strings.NewReader("changed"), &cms.VerifyOptions{SignatureOnly: true})
	if !errors.Is(err, onecrypto.ErrTampered) || res.Signers[0].SignatureValid {
		t.Fatal(err)
	}
	got := map[string]cms.CheckStatus{}
	for _, c := range res.Signers[0].Checks {
		got[c.Rule] = c.Status
	}
	if got["message-digest"] != cms.CheckFailed || got["signature"] != cms.CheckPassed || got["content-type"] != cms.CheckPassed {
		t.Error(got)
	}
}

func FuzzParseSignerInfo(f *testing.F) {
	sd, err := cms.ParseSignedData(read(f, "openssl/p256.der"), policy.Limits{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sd.Signers[0].Raw)
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := cms.ParseSignerInfo(data, policy.Limits{})
		if err != nil {
			return
		}
		if again, err := cms.ParseSignerInfo(s.Raw, policy.Limits{}); err != nil || !bytes.Equal(again.Signature, s.Signature) {
			t.Fatal("what was accepted does not parse again:", err)
		}
	})
}
