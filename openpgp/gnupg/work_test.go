package gnupg_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func certify(t *testing.T, by party, target *openpgp.Certificate, userID string, how openpgp.Certification) {
	t.Helper()
	if err := by.c.Certify(target, userID, &openpgp.EditOptions{Key: by.key, Certification: &how}); err != nil {
		t.Fatal(err)
	}
}

// junked returns a copy of target whose user ID carries count certifications
// that name every issuer and do not check.
func junked(t *testing.T, target *openpgp.Certificate, userID string, issuers []party, count int) *openpgp.Certificate {
	t.Helper()
	signed := issuers[0].vouch(t, target, userID)
	var b bytes.Buffer
	if _, err := signed.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	list, err := packet.Parse(b.Bytes(), policy.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	add := func(p packet.Packet) {
		if out, err = packet.AppendPacket(out, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range list {
		s, ok := f.Packet.(*packet.Signature)
		if !ok || !slices.ContainsFunc(s.Hashed, func(p packet.Subpacket) bool {
			return p.Type == packet.SubIssuerFingerprint && bytes.Equal(p.Data[1:], issuers[0].c.Fingerprint())
		}) {
			add(f.Packet)
			continue
		}
		for _, p := range issuers[1:] {
			s.Unhashed = append(s.Unhashed, packet.Subpacket{Type: packet.SubIssuerFingerprint, Data: append([]byte{4}, p.c.Fingerprint()...)})
		}
		good := s.MPIs
		for i := range count {
			bad := *s
			if bad.Raw != nil {
				bad.Raw = binary.BigEndian.AppendUint32(slices.Clone(s.Raw[:len(s.Raw)-4]), uint32(i))
			} else {
				v := binary.BigEndian.AppendUint32(slices.Clone(good[1].Bytes[:28]), uint32(i))
				bad.MPIs = []packet.MPI{good[0], packet.NewMPI(v)}
			}
			add(&bad)
		}
	}
	ring, err := openpgp.ParseCertificates(out, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return ring[0]
}

// Certifications that do not check count against one bound for the whole
// network, however they are spread over issuers and certificates.
func TestFailedChecksAreBounded(t *testing.T) {
	var ring openpgp.Keyring
	var issuers []party
	for i := range 4 {
		p := newParty(t, fmt.Sprintf("Issuer %d <i@example.org>", i))
		issuers, ring = append(issuers, p), append(ring, p.c)
	}
	for i := range 3 {
		id := fmt.Sprintf("Target %d <t@example.org>", i)
		ring = append(ring, junked(t, newParty(t, id).c, id, issuers, 8))
	}
	const checks = 3 * 8 * 4
	n, err := gnupg.NewNetwork(ring, &gnupg.NetworkOptions{Limits: gnupg.TrustLimits{FailedChecks: checks}})
	if err != nil || len(n.Certifications()) != 0 {
		t.Fatal("within the bound:", err)
	}
	for _, l := range []gnupg.TrustLimits{{FailedChecks: checks - 1}, {Checks: checks}} {
		n, err = gnupg.NewNetwork(ring, &gnupg.NetworkOptions{Limits: l})
		if n != nil || !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", l, err)
		}
	}
}

// An honest keyring stays well within the bounds: a few checks a key and one a
// certification.
func TestHonestKeyringWithinBounds(t *testing.T) {
	const keys, each = 3000, 3
	parties := make([]party, keys)
	ring := make(openpgp.Keyring, keys)
	id := func(i int) string { return fmt.Sprintf("Key %d <k%d@example.org>", i, i) }
	for i := range parties {
		parties[i] = newParty(t, id(i))
		ring[i] = parties[i].c
	}
	for i := range parties {
		for d := 1; d <= each; d++ {
			j := (i + d) % keys
			certify(t, parties[i], ring[j], id(j), openpgp.Certification{})
		}
	}
	n, err := gnupg.NewNetwork(ring, &gnupg.NetworkOptions{Limits: gnupg.TrustLimits{Checks: 8 * keys, FailedChecks: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(n.Certifications()); got != keys*each {
		t.Fatal("certifications:", got)
	}
	a, err := n.Authenticate([][]byte{ring[0].Fingerprint()}, ring[each].Fingerprint(), id(each), 0)
	if err != nil || !a.Authenticated {
		t.Fatal(a.Reason, err)
	}
}

// Matching counts the size of the compiled expression times the length of the
// user ID, and the same question is matched once.
func TestRegexWorkIsBounded(t *testing.T) {
	root, a := newParty(t, "Root <r@example.org>"), newParty(t, "A <a@example.org>")
	long := strings.Repeat("a", 16<<10)
	target := newParty(t, long)
	certify(t, root, a.c, "A <a@example.org>", openpgp.Certification{TrustDepth: 3, TrustAmount: 120})
	build := func(distinct bool) *gnupg.Network {
		ring := openpgp.Keyring{root.c, a.c, target.c}
		for i := range 16 {
			id := fmt.Sprintf("B%d <b@example.org>", i)
			b := newParty(t, id)
			pattern := "(" + strings.Repeat("a*", 500) + ")b"
			if distinct {
				pattern += strings.Repeat("c", i)
			}
			certify(t, a, b.c, id, openpgp.Certification{TrustDepth: 2, TrustAmount: 120, Regex: pattern})
			ring = append(ring, b.c)
		}
		n, err := gnupg.NewNetwork(ring, nil)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	roots := [][]byte{root.c.Fingerprint()}
	ans, err := build(false).Authenticate(roots, target.c.Fingerprint(), long, 0)
	if err != nil || ans.Authenticated {
		t.Fatal("one pattern:", ans, err)
	}
	ans, err = build(true).Authenticate(roots, target.c.Fingerprint(), long, 0)
	if !errors.Is(err, onecrypto.ErrLimit) || ans.Authenticated {
		t.Fatal("sixteen patterns:", ans, err)
	}
}
