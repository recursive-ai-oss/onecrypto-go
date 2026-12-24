package ades_test

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func FuzzVerifyCAdES(f *testing.F) {
	p := newPKI(f)
	for _, level := range []ades.Level{ades.LevelB, ades.LevelLTA} {
		f.Add(p.cadesSign(f, invoice, p.cadesOptions(level)))
	}
	o := p.trust()
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := ades.VerifyCAdES(data, nil, o)
		if err == nil && (res == nil || len(res.Signatures) == 0) {
			t.Error("no error and no signature")
		}
	})
}

func FuzzVerifyPAdES(f *testing.F) {
	p := newPKI(f)
	contents, err := ades.SignPAdES(context.Background(), strings.NewReader(pdfRevision), p.cms(), &ades.CAdESOptions{Level: ades.LevelT, Timestamper: p.tsa})
	if err != nil {
		f.Fatal(err)
	}
	stamp, _ := documentTimestamp(f, p, "<00>")
	f.Add(contents, stamp.Contents, p.crl)
	o := p.trust()
	f.Fuzz(func(t *testing.T, contents, stamp, crl []byte) {
		document := ades.PDFSignature{SubFilter: ades.SubFilterDocumentTimestamp, Contents: stamp,
			SignedContent: bytes.NewReader(contents), RevisionEnd: 1 << 20}
		res, err := ades.VerifyPAdES([]ades.PDFSignature{pdfSignature(contents, []byte(pdfRevision)), document}, ades.PDFStore{CRLs: [][]byte{crl}}, o)
		if err == nil && res == nil {
			t.Error("no error and no result")
		}
	})
}

func FuzzReadASiC(f *testing.F) {
	p := newPKI(f)
	for _, sign := range []func(*ades.ASiC) error{
		func(a *ades.ASiC) error { return a.SignCAdES(context.Background(), nil, p.cms(), nil) },
		func(a *ades.ASiC) error { return a.SignXAdES(context.Background(), nil, p.signer, nil) },
	} {
		a := newContainer(f, twoFiles)
		if err := sign(a); err != nil {
			f.Fatal(err)
		}
		data, err := a.Bytes()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add(zipFile("", mimetype, zipEntry{name: "a", data: "b"}))
	f.Add(zipFile("note", mimetype, zipEntry{name: "d/", attributes: 0x10},
		zipEntry{name: "\u00e9", data: "PK\x07\x08", flags: 1 << 11, descriptor: true, zeroLocal: true}))
	f.Add(zipFile("", mimetype, zipEntry{name: "a", data: "b", gap: string(zipFile("", zipEntry{name: "hidden"})), attributes: 0o120777 << 16}))
	refused, read := asicOddities(f)
	for _, seeds := range []map[string][]byte{refused, read} {
		for _, name := range slices.Sorted(maps.Keys(seeds)) {
			f.Add(seeds[name])
		}
	}
	o := p.trust()
	o.Container = ades.ASiCLimits{EntryBytes: 1 << 20, TotalBytes: 4 << 20}
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := ades.ReadASiC(data, o.Container)
		if err != nil {
			return
		}
		// What is accepted is written so that it reads the same.
		written, err := a.Bytes()
		if err != nil {
			return
		}
		b, err := ades.ReadASiC(written, ades.ASiCLimits{Ratio: 1 << 30})
		if err != nil {
			t.Fatal("cannot read what was written:", err)
		}
		for _, file := range a.DataFiles() {
			if got, ok := b.File(file.Name); !ok || !bytes.Equal(got, file.Data) {
				t.Fatal("a file changed:", file.Name)
			}
		}
		ades.VerifyASiC(data, o)
	})
}

func FuzzParseASiCManifest(f *testing.F) {
	m, err := ades.NewASiCManifest("META-INF/signature001.p7s", "application/pkcs7-signature", twoFiles, 0, "a.txt")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(m)
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ades.ParseASiCManifest(data, xmldsig.Limits{})
		if err == nil && (m.Signature == "" || len(m.Objects) == 0) {
			t.Error("an empty manifest was accepted")
		}
	})
}
