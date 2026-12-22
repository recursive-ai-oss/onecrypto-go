package gnupg_test

import (
	"context"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/policy"
)

// Local certifications are stored only when asked for.
func TestLocalCertificationsStored(t *testing.T) {
	signer, target := newParty(t, "a <a@example.org>"), newParty(t, "b <b@example.org>")
	if err := signer.c.Certify(target.c, "b <b@example.org>", &openpgp.EditOptions{PrivateKey: signer.key, Time: time.Now(),
		Certification: &openpgp.Certification{Local: true}}); err != nil {
		t.Fatal(err)
	}
	all := len(target.c.UserIDs[0].Signatures)
	stored := func(c *openpgp.Certificate) int { return len(c.UserIDs[0].Signatures) }

	for want, local := range map[int]bool{all - 1: false, all: true} {
		dir := gnupg.NewCertDir(t.TempDir(), gnupg.Limits{})
		insert := dir.Insert
		box := gnupg.NewKeybox(time.Now())
		add := box.Add
		if local {
			insert, add = dir.InsertWithLocal, box.AddWithLocal
		}
		name, err := insert(context.Background(), target.c)
		if err != nil {
			t.Fatal(err)
		}
		file, err := dir.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		ring, err := openpgp.ParseCertificates(file.Data, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if stored(ring[0]) != want {
			t.Error("cert-d", local, stored(ring[0]))
		}
		if err := add(target.c); err != nil {
			t.Fatal(err)
		}
		boxed, err := box.Certificates(gnupg.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if stored(boxed[0]) != want {
			t.Error("keybox", local, stored(boxed[0]))
		}
	}
}
