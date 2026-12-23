package inventory

import (
	"context"
	"encoding/asn1"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/pkix"
)

// What someone else issued gets no power from the caller's CA.
func TestForeignCertificates(t *testing.T) {
	dir, _, _, q := withCA(t)
	other := issue(t, "other CA", nil, true)
	ocsp, err := pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}})
	if err != nil {
		t.Fatal(err)
	}
	issuers := put(t, dir, "old-ca.pem", other.cert.PEM())
	for name, foreign := range map[string]*pair{
		"sub": issue(t, "sub", other, true), "responder": issue(t, "responder", other, false, ocsp),
		"stranger": issue(t, "stranger", nil, true),
	} {
		f := q
		f.Path = put(t, dir, name+".pem", foreign.cert.PEM())
		refused(t, dir, f, InvalidOriginal)
		if name != "stranger" {
			f.VerifyCertificates = []string{issuers}
		} else {
			f.Force = "cross-certification agreed"
		}
		fix(t, f)
	}
	// An end-entity the caller picks may move to a new CA, and the report
	// says where it did not come from.
	f := q
	f.Path = put(t, dir, "moved.pem", issue(t, "moved", other, false).cert.PEM())
	if r := fix(t, f); !strings.Contains(strings.Join(r.Report, "\n"), "neither this CA") {
		t.Fatal(r.Report)
	}
	// One that a list turned up may not.
	f.Path = put(t, dir, "listed.pem", issue(t, "listed", other, false).cert.PEM())
	before := entries(t, dir)
	out := FixAll(context.Background(), []Finding{{Verb: Reissue, Location: filepath.ToSlash(f.Path)},
		{Verb: Reissue, Location: filepath.ToSlash(q.CACertificate)}}, Request{CACertificate: q.CACertificate,
		CAKey: q.CAKey, Apply: true, Time: fixTime})
	var fe *FixError
	if len(out) != 1 || !errors.As(out[0].Err, &fe) || fe.Failure != InvalidOriginal || !slices.Equal(before, entries(t, dir)) {
		t.Fatal(out)
	}
}

func TestCAExtensions(t *testing.T) {
	dir, ca, _, q := withCA(t)
	private := pkix.Extension{ID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 7}, Value: []byte{5, 0}}
	q.Path = put(t, dir, "extra.pem", issue(t, "extra", ca, false, private).cert.PEM())
	r := fix(t, q)
	if _, ok := readCertificate(t, r.Files[0]).Extensions.Find(private.ID); ok {
		t.Fatal("an unknown extension was signed")
	}
	if !strings.Contains(strings.Join(r.Report, "\n"), "1.3.6.1.4.1.99999.7") {
		t.Fatal("not reported", r.Report)
	}
	private.Critical = true
	q.Path = put(t, dir, "critical.pem", issue(t, "critical", ca, false, private).cert.PEM())
	refused(t, dir, q, UnsupportedInput)
	q.Force = "no"
	refused(t, dir, q, UnsupportedInput)
}
