package inventory

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
)

func usages(t *testing.T, usage x509.KeyUsage, purpose ...asn1.ObjectIdentifier) []pkix.Extension {
	t.Helper()
	ku, err := pkix.KeyUsageExtension(usage)
	if err != nil {
		t.Fatal(err)
	}
	out := []pkix.Extension{ku}
	if len(purpose) > 0 {
		value, err := asn1.Marshal(purpose)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: value})
	}
	return out
}

// A signer known through a CA needs a certificate for signing.
func TestReSignPurpose(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	ca := issue(t, "CA", nil, true)
	server := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	for i, c := range []struct {
		extensions []pkix.Extension
		ok         bool
	}{
		{nil, true},
		{usages(t, x509.KeyUsageContentCommitment), true},
		{usages(t, x509.KeyUsageDigitalSignature, server, signingPurposes[2]), true},
		{usages(t, x509.KeyUsageDigitalSignature, server), false},
		{usages(t, x509.KeyUsageKeyEncipherment), false},
	} {
		leaf := issue(t, "leaf", ca, false, c.extensions...)
		signed, err := cms.SignBytes([]byte("content"), []cms.Signer{signer(t, leaf)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		name := string(rune('a' + i))
		q := Request{Verb: ReSign, Path: put(t, dir, name+".p7m", signed), SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()),
			SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")), VerifyCertificates: []string{put(t, dir, "ca.pem", ca.cert.PEM())}}
		if c.ok {
			fix(t, q)
			continue
		}
		refused(t, dir, q, InvalidOriginal)
		q.VerifyCertificates = []string{put(t, dir, name+".pem", leaf.cert.PEM())}
		fix(t, q)
	}
}

// The PDF functions say what is in a file; whether it is signed again is
// decided here.
func TestReSignPDFDecision(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	friend := issue(t, "friend", nil, false)
	stranger := issue(t, "stranger", nil, false)
	file := []byte("%PDF-1.7\n")
	for name, c := range map[string]struct {
		found []PDFSignature
		err   error
		ok    bool
	}{
		"good":     {[]PDFSignature{{Certificate: friend.cert}, {DocumentTimestamp: true}}, nil, true},
		"error":    {[]PDFSignature{{Certificate: friend.cert}}, errors.New("changed"), false},
		"stranger": {[]PDFSignature{{Certificate: stranger.cert}, {Certificate: friend.cert}}, nil, false},
		"unknown":  {[]PDFSignature{{}}, nil, false},
		"filled":   {[]PDFSignature{{Certificate: friend.cert, Added: "a form field was filled in"}}, nil, false},
		"covered":  {[]PDFSignature{{Certificate: friend.cert, Added: "filled"}, {Certificate: friend.cert}}, nil, true},
		"stamps":   {[]PDFSignature{{DocumentTimestamp: true}}, nil, false},
	} {
		signed := false
		q := Request{Verb: ReSign, Path: put(t, dir, name+".pdf", file), SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()),
			SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")), VerifyCertificates: []string{put(t, dir, "friend.pem", friend.cert.PEM())},
			Time: fixTime, PDF: &PDF{
				Verify: func(context.Context, []byte, *PDFVerifyOptions) ([]PDFSignature, error) { return c.found, c.err },
				Sign: func(_ context.Context, data []byte, _ cms.Signer, _ *PDFSignOptions) ([]byte, error) {
					signed = true
					return append(data, '+'), nil
				},
			}}
		_, err := Fix(context.Background(), q)
		if (err == nil) != c.ok || signed != c.ok {
			t.Errorf("%s: signed %v, %v", name, signed, err)
		}
	}
}

// What an authority sends names no file outside the challenge directory and
// replaces none.
func TestACMEPublish(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	o := &ACMEOrder{webroot: root}
	for _, token := range []string{"", "..", "../x", "a/b", `a\b`, "a.b", strings.Repeat("a", 257)} {
		if _, err := o.Publish(token, token+".thumb"); err == nil {
			t.Errorf("%q was published", token)
		}
	}
	if _, err := o.Publish("token", "other.thumb"); err == nil {
		t.Error("a key authorization of another token was published")
	}
	remove, err := o.Publish("token", "token.thumb")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, ".well-known", "acme-challenge", "token")
	if data, err := os.ReadFile(name); err != nil || !bytes.Equal(data, []byte("token.thumb")) {
		t.Fatal(string(data), err)
	}
	if _, err := o.Publish("token", "token.thumb"); err == nil {
		t.Error("a file was overwritten")
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Error("not removed", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	linked := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(linked, ".well-known")); err != nil {
		t.Fatal(err)
	}
	if _, err := (&ACMEOrder{webroot: linked}).Publish("token", "token.thumb"); err == nil {
		t.Error("written through a link out of the web root")
	}
}
