package cms_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	stdpkix "crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

type identity struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (i identity) signer() cms.Signer { return cms.Signer{Certificate: i.cert, Key: i.key} }

// identities makes one self-signed certificate of each kind of key.
var identities = sync.OnceValue(func() map[string]identity {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	keys := map[string]crypto.Signer{"rsa": rsaKey}
	for name, curve := range map[string]elliptic.Curve{
		"p224": elliptic.P224(), "p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521(),
	} {
		if keys[name], err = ecdsa.GenerateKey(curve, rand.Reader); err != nil {
			panic(err)
		}
	}
	if _, keys["ed25519"], err = ed25519.GenerateKey(rand.Reader); err != nil {
		panic(err)
	}
	out := map[string]identity{}
	for name, key := range keys {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(len(name))),
			Subject:      stdpkix.Name{CommonName: name},
			NotBefore:    time.Unix(0, 0),
			NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			SubjectKeyId: []byte(name),
		}
		raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			panic(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			panic(err)
		}
		out[name] = identity{cert, key}
	}
	return out
})

// openssl verifies msg with the openssl command, the independent reader. res
// is what this package made of msg.
func openssl(t *testing.T, res *cms.Result, msg, content []byte, detached bool, extra ...string) {
	t.Helper()
	major, minor := 1, 1
	for _, s := range res.Signers {
		// Older versions cannot verify EdDSA in CMS (RFC 8419).
		if s.KeyAlgorithm == policy.Ed25519 || s.KeyAlgorithm == policy.Ed448 {
			major, minor = 3, 5
		}
	}
	path := opensslNeeding(t, major, minor)
	if path == "" {
		return
	}
	dir := t.TempDir()
	in, data, out := filepath.Join(dir, "msg.der"), filepath.Join(dir, "content"), filepath.Join(dir, "out")
	if err := os.WriteFile(in, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"cms", "-verify", "-binary", "-inform", "DER", "-in", in, "-out", out}
	if len(extra) == 0 {
		args = append(args, "-noverify")
	}
	if detached {
		if err := os.WriteFile(data, content, 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-content", data)
	}
	if b, err := exec.Command(path, append(args, extra...)...).CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v\n%s", err, b)
	}
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, content) {
		t.Fatal("openssl read other content", err)
	}
}

// verified checks a signed message with this package, in every way that
// applies, and then with OpenSSL.
func verified(t *testing.T, msg, content []byte, detached bool, external bool) *cms.Result {
	t.Helper()
	var res *cms.Result
	var err error
	if detached {
		res, err = cms.VerifyDetached(bytes.NewReader(msg), bytes.NewReader(content), sigOnly)
	} else {
		var got []byte
		if got, res, err = cms.VerifyBytes(msg, sigOnly); err == nil && !bytes.Equal(got, content) {
			t.Fatal("content differs")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if external {
		openssl(t, res, msg, content, detached)
	}
	return res
}

func isDER(t *testing.T, msg []byte) {
	t.Helper()
	if _, err := (der.Options{DER: true}).Decode(msg); err != nil {
		t.Error("not DER:", err)
	}
	// SET OF order, which the decoder does not judge.
	sd := children(t, children(t, msg)[1].Content)
	var sorted func(e der.Element)
	sorted = func(e der.Element) {
		if !e.Constructed {
			return
		}
		f, err := e.Children()
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range f {
			if i > 0 && e.IsUniversal(der.TagSet) && bytes.Compare(f[i-1].Raw, c.Raw) > 0 {
				t.Error("SET OF not sorted")
			}
			sorted(c)
		}
	}
	sorted(sd[0])
}

func TestSign(t *testing.T) {
	content := []byte("Content-Type: text/plain\r\n\r\nsigned by us\r\n")
	long := bytes.Repeat([]byte("0123456789abcdef"), 20000) // several segments
	ids := identities()
	type variant struct {
		name   string
		key    string
		change func(*cms.Signer)
		// external is false for the forms OpenSSL does not read.
		external bool
	}
	var variants []variant
	for _, key := range []string{"rsa", "p224", "p256", "p384", "p521", "ed25519"} {
		variants = append(variants,
			variant{key, key, func(*cms.Signer) {}, true},
			variant{key + " by key identifier", key, func(s *cms.Signer) { s.SubjectKeyID = true }, true},
			// OpenSSL cannot verify Ed25519 without signed attributes.
			variant{key + " without attributes", key, func(s *cms.Signer) { s.NoSignedAttributes = true }, key != "ed25519"})
	}
	for _, h := range []crypto.Hash{crypto.SHA224, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512} {
		for _, key := range []string{"rsa", "p256"} {
			variants = append(variants,
				variant{key + " " + h.String(), key, func(s *cms.Signer) { s.Hash = h }, true},
				variant{key + " without attributes " + h.String(), key, func(s *cms.Signer) { s.Hash, s.NoSignedAttributes = h, true }, true})
		}
		// OpenSSL does not write or read RSASSA-PSS with SHA-3.
		variants = append(variants, variant{"rsa pss " + h.String(), "rsa", func(s *cms.Signer) { s.Hash, s.PSS = h, true },
			!strings.HasPrefix(h.String(), "SHA3")})
	}
	variants = append(variants, variant{"rsa pss", "rsa", func(s *cms.Signer) { s.PSS = true }, true})

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			s := ids[v.key].signer()
			v.change(&s)
			signers := []cms.Signer{s}
			announced, err := cms.MICAlg(signers...)
			if err != nil {
				t.Fatal(err)
			}
			opts := &cms.SignOptions{Detached: true}
			check := func(msg []byte, content []byte, detached bool) {
				t.Helper()
				res := verified(t, msg, content, detached, v.external)
				if got := strings.ToLower(string(res.Signers[0].DigestAlgorithm)); got != announced {
					t.Error("announced", announced, "signed", got)
				}
				if len(res.Signers[0].Warnings) != 0 {
					t.Error(res.Signers[0].Warnings)
				}
			}
			msg, err := cms.SignBytes(content, signers, opts)
			if err != nil {
				t.Fatal(err)
			}
			isDER(t, msg)
			check(msg, content, true)
			msg, err = cms.SignBytes(content, signers, nil)
			if err != nil {
				t.Fatal(err)
			}
			isDER(t, msg)
			check(msg, content, false)

			var out bytes.Buffer
			err = cms.Sign(&out, iotest.HalfReader(bytes.NewReader(long)), signers, nil)
			if v.key == "ed25519" && s.NoSignedAttributes {
				if !errors.Is(err, onecrypto.ErrUnsupported) || out.Len() != 0 {
					t.Fatal(err, out.Len())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			check(out.Bytes(), long, false)
			var streamed bytes.Buffer
			if _, err := cms.Verify(&streamed, bytes.NewReader(out.Bytes()), sigOnly); err != nil || !bytes.Equal(streamed.Bytes(), long) {
				t.Error("stream:", err)
			}
		})
	}
}

func TestSignSeveral(t *testing.T) {
	ids := identities()
	content := []byte("several signers")
	smime := cms.Attribute{Type: cms.OIDAttributeSMIMECapabilities, Values: [][]byte{{0x30, 0}}}
	custom := cms.Attribute{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Values: [][]byte{octets([]byte("b")), octets([]byte("a"))}}
	signers := []cms.Signer{ids["rsa"].signer(), ids["p384"].signer(), ids["ed25519"].signer()}
	signers[0].SignedAttributes = []cms.Attribute{custom, smime}
	signers[0].UnsignedAttributes = []cms.Attribute{custom}
	crl := read(t, "rfc4134/CarlRSACRLForAll.crl")
	when := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	msg, err := cms.SignBytes(content, signers, &cms.SignOptions{
		SigningTime: when, CRLs: [][]byte{crl}, Certificates: []*x509.Certificate{ids["p256"].cert, ids["rsa"].cert},
		ContentType: cms.OIDData,
	})
	if err != nil {
		t.Fatal(err)
	}
	isDER(t, msg)
	res := verified(t, msg, content, false, true)
	// OpenSSL also checks the signing-certificate attribute when asked to.
	var anchors []byte
	for _, name := range []string{"rsa", "p384", "ed25519"} {
		anchors = append(anchors, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ids[name].cert.Raw})...)
	}
	bundle := filepath.Join(t.TempDir(), "anchors.pem")
	if err := os.WriteFile(bundle, anchors, 0o600); err != nil {
		t.Fatal(err)
	}
	openssl(t, res, msg, content, false, "-cades", "-CAfile", bundle, "-partial_chain", "-purpose", "any")
	if len(res.Signers) != 3 || len(res.Certificates) != 4 || len(res.CRLs) != 1 {
		t.Fatal(len(res.Signers), len(res.Certificates), len(res.CRLs))
	}
	for _, r := range res.Signers {
		if !r.SigningTime.Equal(when) {
			t.Error("signing time", r.SigningTime)
		}
		if r.Certificate.Subject.CommonName == "rsa" {
			v, _ := r.Signer.SignedAttribute(custom.Type)
			if len(v) != 2 {
				t.Error("signed attribute lost")
			}
			if _, ok := r.Signer.UnsignedAttribute(custom.Type); !ok {
				t.Error("unsigned attribute lost")
			}
		}
	}

	// Empty content, in memory and streamed.
	empty, err := cms.SignBytes(nil, signers[:1], nil)
	if err != nil {
		t.Fatal(err)
	}
	verified(t, empty, []byte{}, false, true)
	var streamed bytes.Buffer
	if err := cms.Sign(&streamed, strings.NewReader(""), signers[:1], nil); err != nil {
		t.Fatal(err)
	}
	verified(t, streamed.Bytes(), []byte{}, false, true)

	// Without signing time and certificates.
	msg, err = cms.SignBytes(content, signers[1:2], &cms.SignOptions{NoSigningTime: true, NoCertificates: true})
	if err != nil {
		t.Fatal(err)
	}
	with := &cms.VerifyOptions{SignatureOnly: true, Certificates: []*x509.Certificate{ids["p384"].cert}}
	_, res, err = cms.VerifyBytes(msg, with)
	if err != nil || len(res.Certificates) != 0 || !res.Signers[0].SigningTime.IsZero() {
		t.Fatal(err)
	}

	// Another content type, which OpenSSL reads too.
	tst := &cms.SignOptions{ContentType: cms.OIDTSTInfo}
	msg, err = cms.SignBytes(content, signers[:1], tst)
	if err != nil {
		t.Fatal(err)
	}
	if res := verified(t, msg, content, false, true); !res.ContentType.Equal(cms.OIDTSTInfo) {
		t.Error(res.ContentType)
	}
	bare := signers[1]
	bare.NoSignedAttributes = true
	if _, err := cms.SignBytes(content, []cms.Signer{bare}, tst); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("no attributes on another content type:", err)
	}
}

// badKey is a signer that does not do what it says.
type badKey struct {
	crypto.Signer
	sign func() ([]byte, error)
}

func (b badKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return b.sign() }

func TestSignRefuses(t *testing.T) {
	ids := identities()
	content := []byte("content")
	broken := errors.New("the token was removed")
	for _, name := range []string{"rsa", "p256", "ed25519"} {
		for what, key := range map[string]badKey{
			"garbage": {ids[name].key, func() ([]byte, error) { return make([]byte, 64), nil }},
			"nothing": {ids[name].key, func() ([]byte, error) { return nil, nil }},
			"error":   {ids[name].key, func() ([]byte, error) { return nil, broken }},
		} {
			s := []cms.Signer{ids["p384"].signer(), {Certificate: ids[name].cert, Key: key}}
			want := onecrypto.ErrTampered
			if what == "error" {
				want = broken
			}
			msg, err := cms.SignBytes(content, s, nil)
			if !errors.Is(err, want) || msg != nil {
				t.Error(name, what, err)
			}
			var out bytes.Buffer
			if err := cms.Sign(&out, bytes.NewReader(content), s, &cms.SignOptions{Detached: true}); !errors.Is(err, want) || out.Len() != 0 {
				t.Error(name, what, "detached:", err)
			}
			// What was streamed before the failure is not a message.
			out.Reset()
			if err := cms.Sign(&out, bytes.NewReader(content), s, nil); !errors.Is(err, want) {
				t.Error(name, what, "streamed:", err)
			}
			if _, _, err := cms.VerifyBytes(out.Bytes(), sigOnly); !errors.Is(err, onecrypto.ErrFormat) {
				t.Error(name, what, "unfinished message:", err)
			}
		}
	}

	rsaSigner := ids["rsa"].signer()
	for name, c := range map[string]struct {
		change func(*cms.Signer)
		want   error
	}{
		"no key":          {func(s *cms.Signer) { s.Key = nil }, onecrypto.ErrWrongKey},
		"no certificate":  {func(s *cms.Signer) { s.Certificate = nil }, onecrypto.ErrWrongKey},
		"other key":       {func(s *cms.Signer) { s.Key = ids["p256"].key }, onecrypto.ErrWrongKey},
		"SHA-1":           {func(s *cms.Signer) { s.Hash = crypto.SHA1 }, onecrypto.ErrPolicy},
		"MD5":             {func(s *cms.Signer) { s.Hash = crypto.MD5 }, onecrypto.ErrPolicy},
		"PSS with EC":     {func(s *cms.Signer) { *s = ids["p256"].signer(); s.PSS = true }, onecrypto.ErrUnsupported},
		"Ed25519 SHA-256": {func(s *cms.Signer) { *s = ids["ed25519"].signer(); s.Hash = crypto.SHA256 }, onecrypto.ErrUnsupported},
		"attribute not DER": {func(s *cms.Signer) {
			s.SignedAttributes = []cms.Attribute{{Type: cms.OIDAttributeSMIMECapabilities, Values: [][]byte{{0x30, 0x80, 0, 0}}}}
		}, onecrypto.ErrFormat},
		"unsigned message digest": {func(s *cms.Signer) {
			s.UnsignedAttributes = []cms.Attribute{{Type: cms.OIDAttributeMessageDigest, Values: [][]byte{{5, 0}}}}
		}, onecrypto.ErrFormat},
	} {
		s := rsaSigner
		c.change(&s)
		var out bytes.Buffer
		if err := cms.Sign(&out, bytes.NewReader(content), []cms.Signer{s}, nil); !errors.Is(err, c.want) || out.Len() != 0 {
			t.Error(name, err)
		}
	}
	strict := &cms.SignOptions{Policy: policy.Strict()}
	if _, err := cms.SignBytes(content, []cms.Signer{rsaSigner}, strict); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("RSA 2048 under Strict:", err)
	}
	if _, err := cms.SignBytes(content, nil, nil); !errors.Is(err, cms.ErrNoSigners) {
		t.Error("no signers:", err)
	}
	bare := rsaSigner
	bare.NoSignedAttributes = true
	msg, err := cms.SignBytes(content, []cms.Signer{rsaSigner}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.ParseSignedData(msg, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cms.SignBytes(sd.Signers[0].SignedAttributesDER(), []cms.Signer{bare}, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("attribute set as content:", err)
	}
}

func TestTwoPhase(t *testing.T) {
	ids := identities()
	content := []byte("signed somewhere else")
	pss := ids["rsa"].signer()
	pss.PSS, pss.SubjectKeyID = true, true
	bare := ids["p521"].signer()
	bare.NoSignedAttributes = true
	signers := []cms.Signer{ids["p256"].signer(), pss, ids["ed25519"].signer(), bare}
	signers[0].UnsignedAttributes = []cms.Attribute{{Type: cms.OIDAttributeSMIMECapabilities, Values: [][]byte{{0x30, 0}}}}
	public := make([]cms.Signer, len(signers))
	for i, s := range signers {
		public[i] = s
		public[i].Key = nil
	}
	sign := func(p *cms.Prepared) [][]byte {
		var out [][]byte
		for i, tbs := range p.ToBeSigned() {
			var data []byte = tbs.Digest
			var opts crypto.SignerOpts = tbs.Hash
			switch {
			case i == 1:
				opts = &rsa.PSSOptions{SaltLength: tbs.Hash.Size(), Hash: tbs.Hash}
			case i == 2:
				data, opts = tbs.Data, crypto.Hash(0)
			}
			signature, err := signers[i].Key.Sign(rand.Reader, data, opts)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, signature)
		}
		return out
	}
	for _, detached := range []bool{true, false} {
		p, err := cms.Prepare(bytes.NewReader(content), public, &cms.SignOptions{Detached: detached})
		if err != nil {
			t.Fatal(err)
		}
		state, err := p.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := cms.ParsePrepared(state, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if again, err := restored.MarshalBinary(); err != nil || !bytes.Equal(again, state) {
			t.Fatal("state does not survive", err)
		}
		signatures := sign(restored)
		var in io.Reader
		if !detached {
			in = bytes.NewReader(content)
		}
		var out bytes.Buffer
		if err := restored.Complete(&out, in, signatures); err != nil {
			t.Fatal(err)
		}
		if detached {
			isDER(t, out.Bytes())
		}
		verified(t, out.Bytes(), content, detached, true)

		// Wrong signatures write nothing.
		var none bytes.Buffer
		bad := append([][]byte{signatures[1]}, signatures[1:]...)
		if !detached {
			in = bytes.NewReader(content)
		}
		if err := restored.Complete(&none, in, bad); !errors.Is(err, onecrypto.ErrTampered) || none.Len() != 0 {
			t.Error("wrong signature:", err)
		}
		if err := restored.Complete(&none, in, signatures[1:]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("missing signature:", err)
		}
		if !detached {
			none.Reset()
			err := restored.Complete(&none, strings.NewReader("other content"), signatures)
			if !errors.Is(err, onecrypto.ErrTampered) {
				t.Error("other content:", err)
			}
			if _, _, err := cms.VerifyBytes(none.Bytes(), sigOnly); !errors.Is(err, onecrypto.ErrFormat) {
				t.Error("unfinished message:", err)
			}
		}
		// A damaged state never panics, and never makes a message that does
		// not verify.
		for i := range state {
			changed := bytes.Clone(state)
			changed[i] ^= 1 << (i % 8)
			if damaged, err := cms.ParsePrepared(changed, policy.Limits{}); err == nil {
				damaged.ToBeSigned()
			}
			if _, err := cms.ParsePrepared(state[:i], policy.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
				t.Fatal("truncated state:", i, err)
			}
		}
	}
}

func TestCountersign(t *testing.T) {
	ids := identities()
	content := []byte("countersigned")
	base, err := cms.SignBytes(content, []cms.Signer{ids["p256"].signer()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var streamed bytes.Buffer
	if err := cms.Sign(&streamed, bytes.NewReader(content), []cms.Signer{ids["p256"].signer()}, nil); err != nil {
		t.Fatal(err)
	}
	for name, msg := range map[string][]byte{"DER": base, "BER": streamed.Bytes(), "openssl": read(t, "openssl/rsa-sha256.der")} {
		t.Run(name, func(t *testing.T) {
			want := content
			if name == "openssl" {
				want = read(t, "openssl/content.txt")
			}
			before := bytes.Clone(msg)
			bare := ids["ed25519"].signer()
			bare.NoSignedAttributes = true
			out := msg
			for _, s := range []cms.Signer{ids["rsa"].signer(), bare} {
				if out, err = cms.Countersign(out, 0, s, nil); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(msg, before) {
				t.Error("the input was changed")
			}
			if name != "BER" {
				isDER(t, out)
			}
			res := verified(t, out, want, false, true)
			counters := res.Signers[0].Countersignatures
			if len(counters) != 2 || !counters[0].SignatureValid || !counters[1].SignatureValid {
				t.Fatalf("%d countersignatures: %+v", len(counters), counters)
			}
			// A broken countersignature is reported and changes nothing else.
			for _, c := range counters {
				bad := bytes.Clone(out)
				i := bytes.Index(bad, c.Signer.Signature)
				bad[i+10] ^= 1
				_, res, err := cms.VerifyBytes(bad, sigOnly)
				if err != nil || !res.Signers[0].SignatureValid {
					t.Fatal(err)
				}
				valid := 0
				for _, c := range res.Signers[0].Countersignatures {
					if c.SignatureValid {
						valid++
					} else if !errors.Is(c.SignatureError, onecrypto.ErrTampered) {
						t.Error(c.SignatureError)
					}
				}
				if valid != 1 {
					t.Error("valid countersignatures:", valid)
				}
			}
			// Nor can a good one rescue a bad signature.
			bad := bytes.Clone(out)
			i := bytes.Index(bad, res.Signers[0].Signer.Signature)
			bad[i+10] ^= 1
			_, res, err := cms.VerifyBytes(bad, sigOnly)
			if !errors.Is(err, onecrypto.ErrTampered) || res.Signers[0].SignatureValid {
				t.Fatal(err)
			}
			for _, c := range res.Signers[0].Countersignatures {
				if c.SignatureValid {
					t.Error("countersignature of another signature value accepted")
				}
			}
			limits := policy.Standard()
			limits.Limits.MaxSigners = 1
			_, _, err = cms.VerifyBytes(out, &cms.VerifyOptions{SignatureOnly: true, Policy: limits})
			if !errors.Is(err, onecrypto.ErrLimit) {
				t.Error("countersignature limit:", err)
			}
		})
	}
	if _, err := cms.Countersign(base, 1, ids["rsa"].signer(), nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("index:", err)
	}
}

func TestSignerFromPSSCertificate(t *testing.T) {
	load := func(name string) *x509.Certificate {
		msg := read(t, "algorithms/"+name+".der")
		sd, err := cms.ParseSignedData(msg, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		c, err := sd.Certificates[0].X509()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, want := range map[string]crypto.Hash{"pss-key": crypto.SHA256, "pss-key-restricted": crypto.SHA384} {
		got, err := cms.Signer{Certificate: load(name)}.DigestAlgorithm()
		if err != nil || got != want {
			t.Error(name, got, err)
		}
	}
	s := cms.Signer{Certificate: load("pss-key-restricted"), Hash: crypto.SHA256}
	if _, err := s.DigestAlgorithm(); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error("digest the key does not allow:", err)
	}
}

func FuzzUnmarshalPrepared(f *testing.F) {
	ids := identities()
	p, err := cms.Prepare(strings.NewReader("content"), []cms.Signer{ids["p256"].signer(), ids["rsa"].signer()}, nil)
	if err != nil {
		f.Fatal(err)
	}
	state, err := p.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(state)
	f.Add([]byte{0x30, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := cms.ParsePrepared(data, policy.Limits{})
		if err != nil {
			return
		}
		again, err := p.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		q, err := cms.ParsePrepared(again, policy.Limits{})
		if err != nil {
			t.Fatal("does not re-read:", err)
		}
		if third, err := q.MarshalBinary(); err != nil || !bytes.Equal(third, again) {
			t.Fatal("not stable", err)
		}
	})
}

func FuzzCountersign(f *testing.F) {
	seeds(f)
	f.Add(read(f, "openssl/rsa-sha256.der"))
	id := identities()["p256"]
	limits := policy.Standard()
	limits.Limits = policy.Limits{MaxContentSize: 1 << 20, MaxMessageOverhead: 1 << 20, MaxElements: 4096}
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := cms.Countersign(data, 0, id.signer(), &cms.SignOptions{Policy: limits})
		if err != nil {
			return
		}
		if _, err := cms.ParseSignedData(out, limits.Limits); err != nil && !errors.Is(err, onecrypto.ErrLimit) {
			t.Fatal("does not re-read:", err)
		}
	})
}
