package openpgp

import (
	"testing"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

func TestLocalNotExported(t *testing.T) {
	a, b := newCertificate(t, Curve25519), newCertificate(t, Curve25519)
	if err := a.Certify(b, "a <a@example.org>", &EditOptions{Certification: &Certification{Local: true}}); err != nil {
		t.Fatal(err)
	}
	for want, part := range map[int]func() (*Certificate, error){1: b.WithoutSecrets, 2: b.WithoutSecretsWithLocal} {
		c, err := part()
		if err != nil {
			t.Fatal(err)
		}
		if n := len(c.UserIDs[0].Signatures); n != want || c.HasSecret() {
			t.Error(n, "signatures, want", want)
		}
	}
}

// The revocation of a local certification is local too.
func TestLocalRevocationNotExported(t *testing.T) {
	a := newCertificate(t, Curve25519)
	const id = "a <a@example.org>"
	for name, local := range map[string][]bool{"local": {true}, "exportable": {false}, "both": {true, false}} {
		b := newCertificate(t, Curve25519)
		for _, l := range local {
			if err := a.Certify(b, id, &EditOptions{Certification: &Certification{Local: l}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := a.RevokeCertification(b, id, RevocationReason{}, nil); err != nil {
			t.Fatal(err)
		}
		c, err := b.WithoutSecrets()
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, sig := range c.UserIDs[0].Signatures {
			if sig.Type == packet.SigCertificationRevocation {
				n++
			}
		}
		want := 1
		if name == "local" {
			want = 0
		}
		if n != want {
			t.Error(name, n, "revocations exported, want", want)
		}
	}
}
