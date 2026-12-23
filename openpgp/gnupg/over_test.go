package gnupg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// A copy over the merge's bound still delivers its revocation to the directory.
func TestCertDirStoresRevocationOverBound(t *testing.T) {
	p := newParty(t, "a <a@example.org>")
	dir := gnupg.NewCertDir(t.TempDir(), gnupg.Limits{})
	name, err := dir.Insert(context.Background(), p.c)
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := p.c.RevocationSignature(openpgp.RevocationReason{Code: 2}, &openpgp.EditOptions{Key: p.key})
	if err != nil {
		t.Fatal(err)
	}
	served, err := p.c.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if err := served.AddRevocation(revocation); err != nil {
		t.Fatal(err)
	}
	// Distinct signatures in the holder's name that do not check.
	s := p.c.UserIDs[0].Signatures[0]
	var data []byte
	for i := range 8193 {
		junk := &packet.Signature{Version: s.Version, Type: packet.SigDirectKey, Algorithm: s.Algorithm, Hash: s.Hash,
			Hashed: s.Hashed, Unhashed: s.Unhashed, MPIs: s.MPIs, Raw: s.Raw, HashPrefix: [2]byte{byte(i), byte(i >> 8)}}
		if data, err = packet.AppendPacket(data, junk); err != nil {
			t.Fatal(err)
		}
	}
	var whole []byte
	packets, err := served.Armored()
	if err != nil {
		t.Fatal(err)
	}
	block, err := packet.DecodeArmor(packets, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := packet.Parse(block.Data, policy.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	primary, err := packet.Append(nil, first[0])
	if err != nil {
		t.Fatal(err)
	}
	whole = append(append(append(whole, primary...), data...), block.Data[len(primary):]...)
	ring, err := openpgp.ParseCertificates(whole, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Insert(context.Background(), ring[0]); !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal(err)
	}
	file, err := dir.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	if ring, err = openpgp.ParseCertificates(file.Data, policy.Limits{}); err != nil {
		t.Fatal(err)
	}
	if !ring[0].Primary.State(time.Time{}, nil).Revoked {
		t.Error("the revocation is not stored")
	}
}
