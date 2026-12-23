package xmldsig_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func testSigner(t testing.TB, key crypto.Signer) xmldsig.Signer {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return xmldsig.Signer{Key: key, Certificate: c}
}

func ecSigner(t testing.TB) xmldsig.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner(t, k)
}

func trust(s ...xmldsig.Signer) *xmldsig.VerifyOptions {
	o := &xmldsig.VerifyOptions{}
	for _, s := range s {
		o.Keys = append(o.Keys, s.Certificate.PublicKey)
	}
	return o
}

func sign(t testing.TB, doc string, s xmldsig.Signer, o *xmldsig.SignOptions) string {
	t.Helper()
	var data []byte
	if doc != "" {
		data = []byte(doc)
	}
	out, err := xmldsig.Sign(data, s, o)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestSignKeysAndForms(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	pss := testSigner(t, rsaKey)
	pss.PSS = true
	sha3 := ecSigner(t)
	sha3.Hash = crypto.SHA3_256
	signers := []xmldsig.Signer{testSigner(t, rsaKey), pss, ecSigner(t), testSigner(t, edKey), sha3}
	for _, k := range []elliptic.Curve{elliptic.P384(), elliptic.P521()} {
		key, _ := ecdsa.GenerateKey(k, rand.Reader)
		signers = append(signers, testSigner(t, key))
	}
	const doc = `<?xml version="1.0" encoding="UTF-8"?>` + "\r\n" + `<a xmlns="urn:a" xmlns:u="urn:u"><b Id="b" u:x="1&#10;">v &amp; w</b></a>`
	for i, s := range signers {
		for _, m := range []string{xmldsig.C14N10, xmldsig.C14N11, xmldsig.ExclusiveC14N, xmldsig.ExclusiveWithComments} {
			for _, noPrefix := range []bool{false, true} {
				out := sign(t, doc, s, &xmldsig.SignOptions{ID: "s", CanonicalizationMethod: m, NoPrefix: noPrefix})
				res, err := xmldsig.Verify([]byte(out), trust(s))
				if err != nil {
					t.Fatalf("signer %d, %s: %v\n%s", i, m, err, out)
				}
				if !strings.HasPrefix(out, doc[:len(doc)-len("</a>")]) || !res.Signatures[0].Covers(res.Document.Root()) {
					t.Fatalf("signer %d: the document changed or is not covered:\n%s", i, out)
				}
			}
		}
	}
}

// Two signatures that each leave all signatures out can be added one after the
// other; two enveloped-signature ones cannot.
func TestSeveralSignatures(t *testing.T) {
	a, b := ecSigner(t), ecSigner(t)
	opts := &xmldsig.SignOptions{References: []xmldsig.SignReference{{Transforms: []xmldsig.Transform{{Algorithm: xmldsig.XPathFilter2}, {Algorithm: xmldsig.ExclusiveC14N}}}}}
	out := sign(t, sign(t, "<doc><p>x</p></doc>", a, opts), b, opts)
	res, err := xmldsig.Verify([]byte(out), trust(a, b))
	if err != nil || len(res.Signatures) != 2 {
		t.Fatal(err, out)
	}
	for _, s := range res.Signatures {
		if !s.Covers(res.Document.Root()) || s.Covers(s.Element) || !s.References[0].WholeDocument {
			t.Error("coverage")
		}
		if n := len(s.References[0].Element.Children()); n != 1 {
			t.Errorf("the view shows %d children", n)
		}
	}
	if _, err := xmldsig.Verify([]byte(out), trust(a)); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("the second signer is not trusted:", err)
	}
	// The default form refuses to add to a signed document.
	if _, err := xmldsig.Sign([]byte(sign(t, "<doc/>", a, nil)), b, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error(err)
	}
}

// The shape of an Office signature: SignedInfo covers an Object whose Manifest
// lists the parts.
func TestManifest(t *testing.T) {
	s := ecSigner(t)
	parts := map[string][]byte{"/word/document.xml": []byte("<d/>"), "/word/media/a.bin": {1, 2, 3}}
	opts := &xmldsig.SignOptions{
		ID:         "sig",
		References: []xmldsig.SignReference{{URI: "#package", Type: xmldsig.Namespace + "Object"}},
		Objects: []xmldsig.Object{{ID: "package", ManifestID: "m", Content: []byte(`<ds:SignatureProperties><ds:SignatureProperty Id="p" Target="#sig"><t>now</t></ds:SignatureProperty></ds:SignatureProperties>`),
			Manifest: []xmldsig.SignReference{{URI: "/word/document.xml", Transforms: []xmldsig.Transform{{Algorithm: xmldsig.C14N10}}}, {URI: "/word/media/a.bin"}}}},
		Resolver: resolver(parts),
	}
	out := []byte(sign(t, "", s, opts))
	verify := trust(s)
	verify.Resolver = resolver(parts)
	res, err := xmldsig.Verify(out, verify)
	if err != nil {
		t.Fatal(err)
	}
	m := res.Signatures[0].Manifests
	if len(m) != 1 || len(m[0].References) != 2 || !bytes.Equal(m[0].References[1].Data, parts["/word/media/a.bin"]) || !m[0].References[0].External {
		t.Fatalf("%+v", m)
	}
	limited, err := xmldsig.Parse(out, xmldsig.Limits{MaxManifestReferences: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limited.Verify(verify); !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal("manifest limit:", err)
	}
	parts["/word/media/a.bin"] = []byte{1, 2, 4}
	if _, err := xmldsig.Verify(out, verify); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal("a changed part was accepted:", err)
	}
	verify.AllowBrokenManifests = true
	res, err = xmldsig.Verify(out, verify)
	if err != nil {
		t.Fatal(err)
	}
	entry := res.Signatures[0].Manifests[0].References[1]
	if entry.Valid || entry.Data != nil || !errors.Is(entry.Err, onecrypto.ErrTampered) || !res.Signatures[0].Manifests[0].References[0].Valid {
		t.Fatalf("%+v", entry)
	}
}

func TestStreamAndUnsignedAddition(t *testing.T) {
	s := ecSigner(t)
	data := bytes.Repeat([]byte("large "), 100000)
	stream := func(string) (xmldsig.External, error) { return xmldsig.External{Stream: bytes.NewReader(data)}, nil }
	opts := &xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: "big"}}, Objects: []xmldsig.Object{{ID: "o"}}, Resolver: stream}
	out := []byte(sign(t, "", s, opts))
	verify := trust(s)
	verify.Resolver = stream
	res, err := xmldsig.Verify(out, verify)
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Signatures[0].References[0]; r.Data != nil || r.Size != int64(len(data)) {
		t.Fatal(r.Size)
	}
	// An empty-element tag is opened to take the addition.
	d, err := xmldsig.Parse(bytes.Replace(out, []byte("></ds:Object>"), []byte("/>"), 1), xmldsig.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	o, _ := d.ElementByID("o")
	added, err := d.Insert(o, []byte(`<later xmlns="urn:later">1</later>`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := added.Verify(verify); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"</ds:Object><ds:Object>", "<a>", "</a>", "<!--", "<![CDATA[", "<a></ds:Object></ds:Signature>", "<p:a/>", "&x;", "<a Id='o'/>"} {
		if _, err := added.Insert(added.Root(), []byte(bad)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := d.Insert(added.Root(), nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("an element of another document was accepted")
	}
}

func TestTwoPhase(t *testing.T) {
	s := ecSigner(t)
	key := s.Key
	s.Key = nil
	p, err := xmldsig.Prepare(nil, s, &xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: "#o"}}, Objects: []xmldsig.Object{{ID: "o", Content: []byte("<x/>")}}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	q, err := xmldsig.ParsePrepared(state, xmldsig.Limits{})
	if err != nil || !bytes.Equal(p.ToSign(), q.ToSign()) || q.SignerOpts().HashFunc() != crypto.SHA256 {
		t.Fatal(err)
	}
	h := q.SignerOpts().HashFunc().New()
	h.Write(q.ToSign())
	value, err := key.Sign(rand.Reader, h.Sum(nil), q.SignerOpts())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, value[:len(value)-1], make([]byte, 64), append([]byte{0}, value...)} {
		if _, err := q.Complete(bad); !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("%x: %v", bad, err)
		}
	}
	d, err := q.Complete(value)
	if err != nil {
		t.Fatal(err)
	}
	s.Key = key
	if _, err := d.Verify(trust(s)); err != nil {
		t.Fatal(err)
	}
	// A state that already holds a value, or is cut, is refused.
	for i := range len(state) {
		if _, err := xmldsig.ParsePrepared(state[:i], xmldsig.Limits{}); err == nil {
			t.Fatalf("accepted %d octets", i)
		}
	}
}

func TestSignRefusals(t *testing.T) {
	s := ecSigner(t)
	sha1 := s
	sha1.Hash = crypto.SHA1
	other := s
	other.Certificate = ecSigner(t).Certificate
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	ref := func(uri string, transforms ...string) *xmldsig.SignOptions {
		r := xmldsig.SignReference{URI: uri}
		for _, a := range transforms {
			r.Transforms = append(r.Transforms, xmldsig.Transform{Algorithm: a})
		}
		return &xmldsig.SignOptions{References: []xmldsig.SignReference{r}}
	}
	for name, c := range map[string]struct {
		signer xmldsig.Signer
		opts   *xmldsig.SignOptions
		want   error
	}{
		"sha1":              {sha1, nil, onecrypto.ErrPolicy},
		"sha1 reference":    {s, &xmldsig.SignOptions{References: []xmldsig.SignReference{{Hash: crypto.SHA1}}}, onecrypto.ErrPolicy},
		"small key":         {testSigner(t, small), nil, onecrypto.ErrPolicy},
		"another key":       {other, nil, onecrypto.ErrWrongKey},
		"no key":            {xmldsig.Signer{}, nil, onecrypto.ErrWrongKey},
		"covers itself":     {s, ref("", xmldsig.ExclusiveC14N), onecrypto.ErrFormat},
		"missing target":    {s, ref("#nothing"), onecrypto.ErrFormat},
		"nothing resolved":  {s, &xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: "x"}}, Resolver: func(string) (xmldsig.External, error) { return xmldsig.External{}, nil }}, onecrypto.ErrUnsupported},
		"empty id":          {s, ref("#"), onecrypto.ErrFormat},
		"no resolver":       {s, ref("file:///etc/passwd"), onecrypto.ErrUnsupported},
		"unknown transform": {s, ref("", "urn:x"), onecrypto.ErrUnsupported},
		"id clash":          {s, &xmldsig.SignOptions{ID: "d"}, onecrypto.ErrFormat},
		"unknown c14n":      {s, &xmldsig.SignOptions{CanonicalizationMethod: "urn:x"}, onecrypto.ErrUnsupported},
		"content":           {s, &xmldsig.SignOptions{Objects: []xmldsig.Object{{Content: []byte("</ds:Object><ds:Object>")}}}, onecrypto.ErrFormat},
	} {
		if _, err := xmldsig.Sign([]byte(`<doc Id="d"/>`), c.signer, c.opts); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzParsePrepared(f *testing.F) {
	s := ecSigner(f)
	for _, doc := range [][]byte{nil, []byte("<a/>")} {
		var d *xmldsig.Document
		opts := &xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: "#o"}}, Objects: []xmldsig.Object{{ID: "o"}}}
		if doc != nil {
			var err error
			if d, err = xmldsig.Parse(doc, xmldsig.Limits{}); err != nil {
				f.Fatal(err)
			}
			opts = nil
		}
		p, err := xmldsig.Prepare(d, s, opts)
		if err != nil {
			f.Fatal(err)
		}
		state, err := p.MarshalBinary()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(state)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := xmldsig.ParsePrepared(data, xmldsig.Limits{MaxSize: 1 << 16, MaxNodes: 1 << 12})
		if err != nil {
			return
		}
		state, err := p.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		again, err := xmldsig.ParsePrepared(state, xmldsig.Limits{})
		if err != nil || !bytes.Equal(p.ToSign(), again.ToSign()) {
			t.Fatal(err)
		}
	})
}
