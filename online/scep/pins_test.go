package scep

import (
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
)

// The registration authorities that are accepted: by either purpose, or named
// by the caller.
func TestRegistrationAuthorities(t *testing.T) {
	csr, key := request(t)
	for name, id := range map[string]asn1.ObjectIdentifier{
		"cmcRA":         {1, 3, 6, 1, 5, 5, 7, 3, 28},
		"request agent": {1, 3, 6, 1, 4, 1, 311, 20, 2, 1},
		"pinned":        nil,
	} {
		var p pki
		if id != nil {
			p = newPKI(t, extendedUsage(t, id))
		} else {
			p = newPKI(t)
		}
		server := p.posing(t)
		c := pinnedTo(server)
		if id == nil {
			sum := sha256.Sum256(p.device.Raw)
			c.RAFingerprints = [][]byte{sum[:]}
		}
		r, err := c.Enroll(context.Background(), csr, key)
		if err != nil || r.Certificate == nil || !server.readBySecond {
			t.Fatal(name, r, err, server.readBySecond)
		}
		if listed, err := c.CACertificates(context.Background()); err != nil || len(listed) != 2 {
			t.Fatal(name, len(listed), err)
		}
	}
}

func TestTrustFirstAnswer(t *testing.T) {
	csr, key := request(t)
	c := pinnedTo(&authority{t: t, ca: newPKI(t).ca})
	c.Fingerprint, c.TrustFirstAnswer = nil, true
	if r, err := c.Enroll(context.Background(), csr, key); err != nil || r.Certificate == nil {
		t.Fatal(r, err)
	}
}

// A CA that cannot take a key leaves the caller with the reason, before
// anything is sent.
func TestTurnedDownAndNothingElseFits(t *testing.T) {
	csr, key := request(t)
	usage, err := pkix.KeyUsageExtension(1 << 5) // certificate signing only
	if err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	ca := make_(t, "CA", &keys()[0].PublicKey, nil, keys()[0], -time.Hour, time.Hour, caConstraints(), usage)
	server := &authority{t: t, ca: ca, list: []*pkix.Certificate{p.device, ca}}
	r, err := pinnedTo(server).Enroll(context.Background(), csr, key)
	if r != nil || err == nil || len(server.types) != 0 {
		t.Fatal(r, err, server.types)
	}
}
