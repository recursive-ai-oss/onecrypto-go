package gnupg_test

import (
	"bytes"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
)

// A keybox or keyring that holds two copies of a certificate answers for it
// with both.
func TestCertificateCopiesInStores(t *testing.T) {
	p := newParty(t, "Member <member@example.org>")
	var clean bytes.Buffer
	if _, err := p.c.WriteTo(&clean); err != nil {
		t.Fatal(err)
	}
	old, err := p.c.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.c.Revoke(p.c.Primary, openpgp.RevocationReason{Code: 2}, &openpgp.EditOptions{Key: p.key}); err != nil {
		t.Fatal(err)
	}
	revoked, err := p.c.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	other := newParty(t, "Other <other@example.org>")
	for name, order := range map[string][]*openpgp.Certificate{
		"clean first":   {old, other.c, revoked},
		"revoked first": {revoked, other.c, old},
	} {
		box := gnupg.NewKeybox(time.Now())
		var stream bytes.Buffer
		for _, c := range order {
			if err := box.Add(c); err != nil {
				t.Fatal(err)
			}
			if _, err := c.WriteTo(&stream); err != nil {
				t.Fatal(err)
			}
		}
		fromBox, err := box.Certificates(gnupg.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		ring, err := gnupg.ParseKeyring(stream.Bytes(), gnupg.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		for store, certs := range map[string]openpgp.Keyring{"keybox": fromBox, "keyring": ring.Certificates} {
			if len(certs) != 2 || !bytes.Equal(certs[0].Fingerprint(), p.c.Fingerprint()) {
				t.Fatal(name, store, "certificates:", len(certs))
			}
			if !certs[0].Primary.State(time.Time{}, nil).Revoked {
				t.Error(name, store, "not revoked")
			}
		}
	}
}
