package gnupg_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// A withdrawn certification of a user ID stays withdrawn when a second copy of
// the user ID carries the certification alone.
func TestWithdrawnCertificationCopies(t *testing.T) {
	const name = "Member <member@example.org>"
	root, member := newParty(t, "Root <root@example.org>"), newParty(t, name)
	packets := func(c *openpgp.Certificate) []*packet.Framed {
		var b bytes.Buffer
		if _, err := c.WriteTo(&b); err != nil {
			t.Fatal(err)
		}
		list, err := packet.Parse(b.Bytes(), policy.Limits{}.WithDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	read := func(list ...[]*packet.Framed) *openpgp.Certificate {
		var b []byte
		var err error
		for _, f := range slices.Concat(list...) {
			if b, err = packet.Append(b, f); err != nil {
				t.Fatal(err)
			}
		}
		ring, err := openpgp.ParseCertificates(b, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		return ring[0]
	}
	target := read(packets(member.c))
	if err := root.c.Certify(target, name, &openpgp.EditOptions{Key: root.key, Time: time.Now().Add(-2 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	certified := packets(target)
	if err := root.c.RevokeCertification(target, name, openpgp.RevocationReason{}, &openpgp.EditOptions{Key: root.key, Time: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	withdrawn := packets(target)
	// The user ID and what follows it: there is no subkey that matters here.
	userID := func(list []*packet.Framed) []*packet.Framed {
		i := slices.IndexFunc(list, func(f *packet.Framed) bool { return f.Packet.Tag() == packet.TagUserID })
		end := i + 1
		for end < len(list) && list[end].Packet.Tag() == packet.TagSignature {
			end++
		}
		return list[i:end]
	}
	for what, c := range map[string]*openpgp.Certificate{
		"certified":   read(certified),
		"withdrawn":   read(withdrawn),
		"copy after":  read(withdrawn, userID(certified)),
		"copy before": read(certified, userID(withdrawn)),
	} {
		n, err := gnupg.NewNetwork(openpgp.Keyring{root.c, c}, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := n.Authenticate([][]byte{root.c.Fingerprint()}, c.Fingerprint(), name, 0)
		if err != nil || a.Authenticated != (what == "certified") || len(c.UserIDs) != 1 {
			t.Error(what, a, err, len(c.UserIDs))
		}
	}
}
