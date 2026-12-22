package openpgp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// Signatures over the same content share its hash, so that their number does
// not multiply the work.
func TestSharedDigests(t *testing.T) {
	v := newVerifier(nil)
	var ds digests
	for range 64 {
		v.start(&ds, &pending{sig: &packet.Signature{Version: 4, Hash: packet.SHA512}})
	}
	if len(ds.writers) != 1 {
		t.Fatal(len(ds.writers), "hashes")
	}
	// Version 6 salts cannot be shared: past the bound a signature is not
	// checked, and the others still count.
	c := newCertificate(t, Curve25519)
	var signers []Signer
	for range maxSaltedDigests + 1 {
		signers = append(signers, Signer{Certificate: c})
	}
	var sigs bytes.Buffer
	if err := SignDetached(&sigs, bytes.NewReader([]byte("x")), signers, nil); err != nil {
		t.Fatal(err)
	}
	o := &VerifyOptions{Certificates: Keyring{c}}
	result, err := detached(sigs.Bytes(), []byte("x"), o)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range result.Signatures {
		if over := i >= maxSaltedDigests; over != (s.Status == StatusRejected) || over != errors.Is(s.Err, onecrypto.ErrLimit) || !over && s.Status != StatusValid {
			t.Error(i, s.Status, s.Err)
		}
	}
	o.AllSigners = true
	if _, err := detached(sigs.Bytes(), []byte("x"), o); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
	// Nothing is hashed for keys that were not given.
	if _, err := detached(sigs.Bytes(), []byte("x"), nil); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error(err)
	}
}

func TestDecompressionRatio(t *testing.T) {
	msg, err := EncryptBytes(make([]byte, 1<<20), nil, &EncryptOptions{Passwords: [][]byte{[]byte("x")}, Compression: packet.ZLIB})
	if err != nil {
		t.Fatal(err)
	}
	o := passwords("x")
	o.Policy = policy.Standard()
	o.Policy.Limits.MaxDecompressionRatio = 10
	if _, _, err := DecryptBytes(msg, nil, o); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
	o.Policy.Limits.MaxDecompressionRatio = 100_000
	if _, _, err := DecryptBytes(msg, nil, o); err != nil {
		t.Error(err)
	}
}

// junk returns signatures like s, of the type given and a second newer, that
// do not check, each one different.
func junk(s *packet.Signature, typ packet.SignatureType, n int) []*packet.Framed {
	hashed := slices.Clone(s.Hashed)
	for i, p := range hashed {
		if p.Type == packet.SubCreationTime {
			hashed[i].Data = be32(binary.BigEndian.Uint32(p.Data) + 1)
		}
	}
	var out []*packet.Framed
	for i := range n {
		out = append(out, &packet.Framed{Packet: &packet.Signature{Version: s.Version, Type: typ, Algorithm: s.Algorithm,
			Hash: s.Hash, Salt: s.Salt, Hashed: hashed, Unhashed: s.Unhashed, MPIs: s.MPIs, Raw: s.Raw,
			HashPrefix: [2]byte{byte(i), ^s.HashPrefix[1]}}})
	}
	return out
}

// Anyone can append signatures to a copy of a certificate.
func TestJunkSelfSignatures(t *testing.T) {
	c := newCertificate(t, Curve25519)
	direct := c.Primary.Signatures[0]
	if direct.Type != packet.SigDirectKey {
		t.Fatal("no direct key signature")
	}
	// The direct key signature is the first one after the primary key.
	with := func(extra []*packet.Framed) *Certificate {
		list := append(append([]*packet.Framed{c.packets[0]}, extra...), c.packets[1:]...)
		n, err := certificateOf(list)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	valid := func(c *Certificate) bool { return c.Primary.State(timeOf(c.Primary.Public.Created+60), nil).Valid }
	for name, extra := range map[string][]*packet.Framed{
		"revocations": junk(direct, packet.SigKeyRevocation, maxSelfChecks+1),
		"direct":      junk(direct, packet.SigDirectKey, maxSelfChecks),
	} {
		hostile := with(extra)
		// What cannot be told apart is not guessed: one copy by itself is
		// refused.
		if valid(hostile) {
			t.Error(name, "the hostile copy is valid")
		}
		stored := with(nil)
		if err := stored.Merge(hostile); err != nil {
			t.Fatal(err)
		}
		if !valid(stored) {
			t.Error(name, "merging the hostile copy spoils the stored one")
		}
		// And a genuine copy repairs one already spoiled.
		if err := hostile.Merge(c); err != nil {
			t.Fatal(err)
		}
		if !valid(hostile) {
			t.Error(name, "the stored copy stays spoiled")
		}
	}
	// A genuine revocation is still merged in.
	revoked := with(nil)
	if err := revoked.Revoke(revoked.Primary, RevocationReason{Code: 2}, nil); err != nil {
		t.Fatal(err)
	}
	stored := with(nil)
	if err := stored.Merge(revoked); err != nil {
		t.Fatal(err)
	}
	if state := stored.Primary.State(timeOf(c.Primary.Public.Created+60), nil); !state.Revoked {
		t.Error("the revocation is lost")
	}
}

// A post-quantum subkey that is refused does not silently give way to the
// classical one.
func TestNoSilentClassicalFallback(t *testing.T) {
	c := newCertificate(t, Curve25519Legacy)
	if _, err := c.AddSubkey(MLKEM768X25519, UsageEncryptStorage|UsageEncryptCommunications, nil); err != nil {
		t.Fatal(err)
	}
	p := policy.Standard()
	p.Rules[policy.MLKEM768] = policy.Rule{Existing: policy.Accepted, Reason: "refused here"}
	if _, err := EncryptBytes([]byte("x"), Keyring{c}, &EncryptOptions{Policy: p}); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error(err)
	}
	if _, err := EncryptBytes([]byte("x"), Keyring{c}, &EncryptOptions{Policy: p, ClassicalOnly: Keyring{c}}); err != nil {
		t.Error(err)
	}
}

// More hidden recipients than private key operations are spent on must not
// hide the one already found.
func TestManyHiddenRecipients(t *testing.T) {
	mine := newCertificate(t, Curve25519Legacy)
	hidden := Keyring{mine}
	for range maxKeyOperations {
		hidden = append(hidden, newCertificate(t, Curve25519Legacy))
	}
	msg, err := EncryptBytes([]byte("x"), nil, &EncryptOptions{Hidden: hidden})
	if err != nil {
		t.Fatal(err)
	}
	if content, _, err := DecryptBytes(msg, Keyring{mine}, nil); err != nil || string(content) != "x" {
		t.Error(err)
	}
}

// The largest limits a caller can set mean no limit, not an empty one.
func TestLargestLimits(t *testing.T) {
	c := newCertificate(t, Curve25519)
	msg, err := EncryptBytes([]byte("x"), Keyring{c}, &EncryptOptions{Compression: packet.ZLIB})
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Standard()
	p.Limits.MaxContentSize, p.Limits.MaxDecompressedSize = math.MaxInt64, math.MaxInt64
	p.Limits.MaxMessageOverhead = math.MaxInt
	if content, _, err := DecryptBytes(msg, Keyring{c}, &DecryptOptions{Policy: p}); err != nil || string(content) != "x" {
		t.Error(err)
	}
	var b bytes.Buffer
	if _, err := c.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCertificates(b.Bytes(), p.Limits); err != nil {
		t.Error(err)
	}
}
