package gnupg

import (
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// Names that anyone can add do not crowd out a designated revoker.
func TestManyRevokerNames(t *testing.T) {
	certs := map[string]*openpgp.Certificate{}
	var names []packet.Subpacket
	var last *openpgp.Certificate
	for range 40 {
		c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"r"}})
		if err != nil {
			t.Fatal(err)
		}
		certs[string(c.Fingerprint())], last = c, c
		names = append(names, packet.Subpacket{Type: packet.SubRevocationKey,
			Data: append([]byte{0x80, byte(c.Primary.Algorithm())}, c.Fingerprint()...)})
	}
	victim, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"v"}})
	if err != nil {
		t.Fatal(err)
	}
	victim.UserIDs[0].Signatures = append(victim.UserIDs[0].Signatures, &packet.Signature{Hashed: names})
	found := revokers(victim, certs)
	if len(found) != len(certs) || found[len(found)-1] != last {
		t.Error(len(found), "of", len(certs), "found")
	}
}
