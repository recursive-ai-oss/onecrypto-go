package openpgp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// unsound returns n different signatures like s, of the type given, that do not
// check.
func unsound(s *packet.Signature, typ packet.SignatureType, n int) []*packet.Framed {
	var out []*packet.Framed
	for i := range n {
		c := *s
		c.Type, c.HashPrefix = typ, [2]byte{byte(i), byte(i >> 8)}
		// Not the real signature's, or the copy would be a duplicate of it.
		if c.HashPrefix == s.HashPrefix {
			c.HashPrefix = [2]byte{byte(n), byte(n >> 8)}
		}
		out = append(out, &packet.Framed{Packet: &c})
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
		c, err := newCertificate(t, kind).Public()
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
		public, err := ring[0].Public()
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
	err := clean.Merge(copyOf(unsound(direct, packet.SigDirectKey, maxMergeChecks+1)))
	if !errors.Is(err, onecrypto.ErrLimit) || !bytes.Equal(before, octetsOf(t, clean.packets)) {
		t.Error(err)
	}
}

func TestLocalNotExported(t *testing.T) {
	a, b := newCertificate(t, Curve25519), newCertificate(t, Curve25519)
	if err := a.Certify(b, "a <a@example.org>", &EditOptions{Certification: &Certification{Local: true}}); err != nil {
		t.Fatal(err)
	}
	for want, part := range map[int]func() (*Certificate, error){1: b.Public, 2: b.PublicWithLocal} {
		c, err := part()
		if err != nil {
			t.Fatal(err)
		}
		if n := len(c.UserIDs[0].Signatures); n != want || c.HasSecret() {
			t.Error(n, "signatures, want", want)
		}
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
			_, r, err := VerifyBytes(msg, &VerifyOptions{Certificates: ring})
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
