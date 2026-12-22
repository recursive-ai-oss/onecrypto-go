package ades_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
)

const pdfRevision = "%PDF-2.0 the octets the byte range selects"

// documentTimestamp makes a document time-stamp over a later revision that
// holds what is given.
func documentTimestamp(t testing.TB, p *pki, holds string) (ades.PDFSignature, func() ades.PDFSignature) {
	file := []byte(pdfRevision + holds + " and the next revision")
	sum := sha256.Sum256(file)
	token, err := p.tsa.Timestamp(context.Background(), crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	make := func() ades.PDFSignature {
		return ades.PDFSignature{
			Field: "Timestamp1", SubFilter: ades.SubFilterDocumentTimestamp, Contents: append(bytes.Clone(token), 0, 0, 0),
			SignedContent: bytes.NewReader(file), RevisionEnd: int64(len(file)),
		}
	}
	return make(), make
}

func TestPAdES(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	contents, err := ades.SignPAdES(ctx, strings.NewReader(pdfRevision), p.cms(), nil)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(o *ades.VerifyOptions, store ades.PDFStore, list ...ades.PDFSignature) (*ades.PAdESResult, error) {
		res, err := ades.VerifyPAdES(list, store, o)
		if res == nil {
			t.Fatal(err)
		}
		return res, err
	}
	entry := func(c []byte) ades.PDFSignature { return pdfSignature(c, []byte(pdfRevision)) }

	res, err := verify(p.trust(), ades.PDFStore{}, entry(contents))
	if err != nil || res.Signatures[0].Level != ades.LevelB {
		t.Fatal("B-B:", err, res.Signatures[0].Level)
	}
	if _, ok := res.Signatures[0].Signer.SigningTime(); ok {
		t.Error("a PDF signature has no signing-time attribute")
	}

	stamped, err := ades.TimestampPAdES(ctx, append(contents, make([]byte, 100)...), &ades.CAdESOptions{Timestamper: p.tsa, Validation: p.trust()})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := ades.SignPAdES(ctx, strings.NewReader(pdfRevision), p.cms(), &ades.CAdESOptions{Level: ades.LevelT, Timestamper: p.tsa})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]byte{stamped, direct} {
		res, err = verify(p.trust(), ades.PDFStore{}, entry(c))
		if err != nil || res.Signatures[0].Level != ades.LevelT {
			t.Fatal("B-T:", err, res.Signatures[0].Level)
		}
	}

	// The validation data makes the file verifiable from the anchors alone.
	store, err := res.ValidationData()
	if err != nil {
		t.Fatal(err)
	}
	alone := p.trust()
	alone.CRLs = nil
	res, err = verify(alone, store, entry(direct))
	if err != nil || res.Signatures[0].Level != ades.LevelLT {
		t.Fatal("B-LT:", err, res.Signatures[0].Level)
	}

	stamp, again := documentTimestamp(t, p, "<"+strings.ToUpper(hex.EncodeToString(direct))+"00>")
	res, err = verify(alone, store, entry(direct), stamp)
	if err != nil || res.Signatures[0].Level != ades.LevelLTA || !res.Signatures[1].DocumentTimestamp {
		t.Fatal("B-LTA:", err, res.Signatures[0].Level)
	}
	if _, err := res.ValidationData(); err != nil {
		t.Error("validation data with a document time-stamp:", err)
	}
	if res.Signatures[0].BestSignatureTime.After(time.Now()) {
		t.Error("best signature time")
	}

	// A time-stamp that does not hold the signature proves nothing of it.
	unrelated, _ := documentTimestamp(t, p, "<00>")
	res, err = verify(alone, store, entry(direct), unrelated)
	if err != nil || res.Signatures[0].Level != ades.LevelLT {
		t.Error("unrelated time-stamp:", err, res.Signatures[0].Level)
	}
	// Nor does one of an earlier revision.
	earlier := again()
	earlier.RevisionEnd = 1
	res, _ = verify(alone, store, entry(direct), earlier)
	if res.Signatures[0].Level != ades.LevelLT {
		t.Error("earlier revision:", res.Signatures[0].Level)
	}

	changedStamp := again()
	changedStamp.SignedContent = strings.NewReader("other")
	res, err = verify(alone, store, changedStamp)
	if !errors.Is(err, onecrypto.ErrTampered) || res.Signatures[0].SubIndication != ades.HashFailure {
		t.Error("changed under a time-stamp:", err)
	}
	res, err = verify(alone, store, pdfSignature(direct, []byte("other")))
	if !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("changed content:", err)
	}
	bad := entry(append(bytes.Clone(direct), 1))
	if _, err = verify(alone, store, bad); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("something after the signature:", err)
	}
	other := entry(direct)
	other.SubFilter = "adbe.x509.rsa_sha1"
	if _, err = verify(alone, store, other); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("SubFilter:", err)
	}
	if _, err = ades.VerifyPAdES(nil, store, alone); !errors.Is(err, ades.ErrNoSignatures) {
		t.Error("none:", err)
	}
}

func TestPreparePAdES(t *testing.T) {
	p := newPKI(t)
	signer := p.cms()
	signer.Key = nil
	prepared, err := ades.PreparePAdES(strings.NewReader(pdfRevision), signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	contents := completePrepared(t, p, prepared, nil)
	if _, err := ades.VerifyPAdES([]ades.PDFSignature{pdfSignature(contents, []byte(pdfRevision))}, ades.PDFStore{}, p.trust()); err != nil {
		t.Error(err)
	}
	if _, err := ades.PreparePAdES(strings.NewReader(pdfRevision), signer, &ades.CAdESOptions{Level: ades.LevelT}); err == nil {
		t.Error("two phases past B-B")
	}
}

func completePrepared(t testing.TB, p *pki, prepared *cms.Prepared, content []byte) []byte {
	tbs := prepared.ToBeSigned()[0]
	signature, err := p.id.PrivateKey.Sign(rand.Reader, tbs.Digest, tbs.Hash)
	if err != nil {
		t.Fatal(err)
	}
	out, err := prepared.CompleteBytes(content, [][]byte{signature})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The bound on time-stamps holds for the file, not for each signature.
func TestPAdESTimestampLimit(t *testing.T) {
	p := newPKI(t)
	contents, err := ades.SignPAdES(context.Background(), strings.NewReader(pdfRevision), p.cms(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attribute := cms.Attribute{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}}
	for range 30 {
		attribute.Values = append(attribute.Values, []byte{0x30, 0})
	}
	contents, err = cms.Augment(contents, cms.Additions{UnsignedAttributes: []cms.Attribute{attribute}}, policyLimits)
	if err != nil {
		t.Fatal(err)
	}
	var list []ades.PDFSignature
	for range 9 {
		list = append(list, pdfSignature(contents, []byte(pdfRevision)))
	}
	if _, err := ades.VerifyPAdES(list, ades.PDFStore{}, p.trust()); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
}
