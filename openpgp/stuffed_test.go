package openpgp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// unsound returns n different signatures like s, of the type given, that do not
// check.
func unsound(s *packet.Signature, typ packet.SignatureType, n int) []*packet.Framed {
	var out []*packet.Framed
	for i := range n {
		prefix := [2]byte{byte(i), byte(i >> 8)}
		// Not the real signature's, or the copy would be a duplicate of it.
		if prefix == s.HashPrefix {
			prefix = [2]byte{byte(n), byte(n >> 8)}
		}
		// A new value: one copied would be written with the bytes it was read
		// from.
		out = append(out, &packet.Framed{Packet: &packet.Signature{Version: s.Version, Type: typ, Algorithm: s.Algorithm,
			Hash: s.Hash, Salt: s.Salt, Hashed: s.Hashed, Unhashed: s.Unhashed, MPIs: s.MPIs, Raw: s.Raw,
			HashPrefix: prefix}})
	}
	return out
}

func octetsOf(t *testing.T, lists ...[]*packet.Framed) []byte {
	t.Helper()
	var b []byte
	var err error
	for _, f := range slices.Concat(lists...) {
		if b, err = packet.Append(b, f); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func usable(c *Certificate) bool {
	return c.Primary.State(timeOf(c.Primary.Public.Created+60), nil).Valid
}

// Anyone can append a user ID with any number of signatures to a copy.
func TestStuffedUserID(t *testing.T) {
	for _, kind := range []KeyType{Curve25519, Curve25519Legacy} {
		c, err := newCertificate(t, kind).WithoutSecrets()
		if err != nil {
			t.Fatal(err)
		}
		own := c.UserIDs[0].Signatures[0]
		added := []*packet.Framed{{Packet: &packet.UserID{ID: []byte("added by anyone")}}}
		data := octetsOf(t, c.packets, added, unsound(own, packet.SigPositiveCertification, maxSelfChecks+1))
		ring, err := ParseCertificates(data, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		found, err := ReadLookupResponse(data, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, header, _, err := ParseAutocryptHeader("addr=a@example.org; keydata=" + base64.StdEncoding.EncodeToString(data))
		if err != nil {
			t.Fatal(err)
		}
		public, err := ring[0].WithoutSecrets()
		if err != nil {
			t.Fatal(err)
		}
		for i, got := range []*Certificate{ring[0], found[0], header, public} {
			if !usable(got) {
				t.Error(kind, i, "disabled by junk on an added user ID")
			}
		}
		// Nothing is removed.
		var written bytes.Buffer
		if _, err := ring[0].WriteTo(&written); err != nil || !bytes.Equal(written.Bytes(), data) {
			t.Error(kind, "not written back as read", err)
		}
		// A genuine signature behind junk on the user's own ID is found.
		behind, err := ParseCertificates(octetsOf(t, c.packets, unsound(own, packet.SigPositiveCertification, maxSelfChecks+8)), policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if !usable(behind[0]) {
			t.Error(kind, "the genuine certification is not found")
		}
		// Past what is checked, the key fails closed.
		beyond, err := ParseCertificates(octetsOf(t, c.packets, added, unsound(own, packet.SigPositiveCertification, maxMergeChecks+maxSelfChecks+1)), policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if usable(beyond[0]) {
			t.Error(kind, "usable though not all could be checked")
		}
	}
}

// Junk in one copy does not use up the bound for the other.
func TestMergeBounds(t *testing.T) {
	c := newCertificate(t, Curve25519)
	direct := c.Primary.Signatures[0]
	copyOf := func(extra []*packet.Framed) *Certificate {
		ring, err := ParseCertificates(octetsOf(t, c.packets[:1], extra, c.packets[1:]), policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		return ring[0]
	}
	revoked := copyOf(nil)
	if err := revoked.Revoke(revoked.Primary, RevocationReason{Code: 2}, nil); err != nil {
		t.Fatal(err)
	}
	stored := copyOf(unsound(direct, packet.SigDirectKey, maxMergeChecks))
	if err := stored.Merge(revoked); err != nil {
		t.Fatal(err)
	}
	if !stored.Primary.State(timeOf(c.Primary.Public.Created+60), nil).Revoked {
		t.Error("the revocation is not applied")
	}
	// The signatures past the bound of the stored copy are kept.
	if len(stored.Primary.Signatures) < 2 || len(stored.UserIDs[0].Signatures) != 1 {
		t.Error("the stored copy lost signatures")
	}
	// An incoming copy over its bound is refused, not cut short.
	clean := copyOf(nil)
	before := octetsOf(t, clean.packets)
	err := clean.Merge(copyOf(unsound(direct, packet.SigDirectKey, maxMergeChecks+2)))
	if !errors.Is(err, onecrypto.ErrLimit) || !bytes.Equal(before, octetsOf(t, clean.packets)) {
		t.Error(err)
	}
	// But for its revocations, which junk ahead of them does not keep out.
	served := copyOf(append(unsound(direct, packet.SigDirectKey, maxMergeChecks+2), revoked.packets[1]))
	if err := served.AddUserID("b <b@example.org>", nil); err != nil {
		t.Fatal(err)
	}
	err = clean.Merge(served)
	if !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal(err)
	}
	if !clean.Primary.State(timeOf(c.Primary.Public.Created+60), nil).Revoked {
		t.Error("the revocation is lost")
	}
	if len(clean.UserIDs) != 1 || len(clean.packets) != len(c.packets)+1 {
		t.Error("more than the revocation was added")
	}
	// Nor does such a copy bring its secret keys.
	public, err := c.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if err := public.Merge(served); !errors.Is(err, onecrypto.ErrLimit) || public.HasSecret() {
		t.Error("secret keys added:", err)
	}
}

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

// Reading a certificate verifies nothing with its key; judging does, once, and
// only for a key worth the cost.
func TestJunkFoundWhenJudged(t *testing.T) {
	c, err := newCertificate(t, Curve25519).WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	added := []*packet.Framed{{Packet: &packet.UserID{ID: []byte("added by anyone")}}}
	data := octetsOf(t, c.packets, added, unsound(c.UserIDs[0].Signatures[0], packet.SigPositiveCertification, maxSelfChecks+1))
	read := func() *Certificate {
		ring, err := ParseCertificates(data, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		return ring[0]
	}
	got := read()
	if got.junk.set != nil {
		t.Fatal("signatures were verified on reading")
	}
	var all sync.WaitGroup
	for range 8 {
		all.Add(1)
		go func() {
			defer all.Done()
			if !usable(got) {
				t.Error("disabled by junk")
			}
		}()
	}
	all.Wait()
	if len(got.junk.set) != maxSelfChecks+1 {
		t.Error(len(got.junk.set), "marked")
	}

	// Under a policy that refuses the key, nothing is verified.
	refused := policy.Standard()
	refused.Rules[policy.Ed25519] = policy.Rule{New: policy.Rejected, Existing: policy.Rejected}
	got = read()
	if got.Primary.State(timeOf(got.Primary.Public.Created+60), refused).Valid || got.junk.set != nil {
		t.Error("looked for junk under a refused key")
	}

	// Nor for a key as costly as a stranger cares to make it.
	modulus := bytes.Repeat([]byte{0xff}, (maxJudgedRSABits+8)/8)
	got = read()
	got.Primary.Public.Algorithm = packet.RSA
	got.Primary.Public.MPIs = []packet.MPI{{Bits: uint16(8 * len(modulus)), Bytes: modulus}, {Bits: 17, Bytes: []byte{1, 0, 1}}}
	if got.junkAmong(policy.Standard(), time.Now()) != nil || got.junk.set != nil {
		t.Error("looked for junk under a large RSA key")
	}
}

// The signatures that fail to check are counted over all user IDs together,
// which leaves a certificate with many of its own alone.
func TestOneBudgetOfChecks(t *testing.T) {
	c := newCertificate(t, Curve25519)
	for i := range maxUserIDs - 1 {
		if err := c.AddUserID(fmt.Sprint("u", i), nil); err != nil {
			t.Fatal(err)
		}
	}
	if !usable(c) {
		t.Error("disabled by its own user IDs")
	}
	public, err := newCertificate(t, Curve25519).WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	own := public.UserIDs[0].Signatures[0]
	lists := [][]*packet.Framed{public.packets}
	for i := range maxFailedChecks/maxSelfChecks + 1 {
		lists = append(lists, []*packet.Framed{{Packet: &packet.UserID{ID: []byte(fmt.Sprint("added ", i))}}},
			unsound(own, packet.SigPositiveCertification, maxSelfChecks))
	}
	ring, err := ParseCertificates(octetsOf(t, lists...), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// No list is over its bound, but together they are: the junk is found.
	if !usable(ring[0]) {
		t.Error("disabled by junk on added user IDs")
	}
	// Where it cannot be found, the judgement ends at the total.
	ring[0].junk = nil
	if usable(ring[0]) {
		t.Error("no bound over the user IDs together")
	}
}

// No work is spent on an RSA key as large as a stranger cares to make it.
func TestOversizedRSAKeyNotJudged(t *testing.T) {
	c, err := newCertificate(t, Curve25519).WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	modulus := bytes.Repeat([]byte{0xff}, (maxJudgedRSABits+8)/8)
	c.Primary.Public.Algorithm = packet.RSA
	c.Primary.Public.MPIs = []packet.MPI{{Bits: uint16(8 * len(modulus)), Bytes: modulus}, {Bits: 17, Bytes: []byte{1, 0, 1}}}
	if s := c.Primary.State(timeOf(c.Primary.Public.Created+60), nil); s.Valid || s.Reason != "RSA key over 8192 bits" {
		t.Error(s.Valid, s.Reason)
	}
}

func TestCleartextHashNamedOnce(t *testing.T) {
	c := newCertificate(t, Curve25519Legacy)
	var b bytes.Buffer
	if err := SignCleartext(&b, strings.NewReader("x\n"), []Signer{{Certificate: c}, {Certificate: c}}, nil); err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(b.String(), "Hash: ")
	line, _, _ := strings.Cut(rest, "\n")
	if line == "" || strings.Contains(line, ",") {
		t.Errorf("Hash header %q", line)
	}
}

// Version 6 signers past the bound on hashes do not fail the message, whether
// or not every signer's key is given.
func TestManySaltedSigners(t *testing.T) {
	var signers []Signer
	var all Keyring
	for range maxSaltedDigests + 1 {
		c := newCertificate(t, Curve25519)
		signers, all = append(signers, Signer{Certificate: c}), append(all, c)
	}
	for _, n := range []int{8, 9, maxSaltedDigests + 1} {
		msg, err := SignBytes([]byte("x"), signers[:n], nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, ring := range []Keyring{all, all[:1], all[n-1 : n]} {
			_, r, err := VerifyBytes(msg, &VerifyOptions{Signers: ring})
			if err != nil {
				t.Fatal(n, len(ring), err)
			}
			count := map[Status]int{}
			for _, s := range r.Signatures {
				count[s.Status]++
			}
			known := min(len(ring), n)
			if count[StatusValid] != min(known, maxSaltedDigests) || count[StatusRejected] != known-min(known, maxSaltedDigests) || count[StatusNoKey] != n-known {
				t.Error(n, len(ring), count)
			}
		}
	}
}
