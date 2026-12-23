package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// A copy with more signatures to check than a merge takes still delivers its
// revocation.
func TestSOPMergeCertsOverBound(t *testing.T) {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a <a@example.org>"}})
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := c.RevocationSignature(openpgp.RevocationReason{Code: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	public, err := c.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if _, err := public.WriteTo(&plain); err != nil {
		t.Fatal(err)
	}
	packets, err := packet.Parse(plain.Bytes(), policy.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	served, err := packet.Append(nil, packets[0])
	if err != nil {
		t.Fatal(err)
	}
	rest := plain.Bytes()[len(served):]
	served = append(served, revocation...)
	// Distinct signatures in the holder's name that do not check.
	s := public.UserIDs[0].Signatures[0]
	for i := range 8193 {
		junk := &packet.Signature{Version: s.Version, Type: packet.SigDirectKey, Algorithm: s.Algorithm, Hash: s.Hash,
			Salt: s.Salt, Hashed: s.Hashed, Unhashed: s.Unhashed, MPIs: s.MPIs, Raw: s.Raw,
			HashPrefix: [2]byte{byte(i), byte(i >> 8)}}
		if served, err = packet.AppendPacket(served, junk); err != nil {
			t.Fatal(err)
		}
	}
	sh := shell{t, t.TempDir()}
	sh.file("served", append(served, rest...))
	var out, errs bytes.Buffer
	env := &environment{stdin: bytes.NewReader(plain.Bytes()), stdout: &out, stderr: &errs, dir: sh.dir,
		getenv: func(string) (string, bool) { return "", false }}
	if code := run(context.Background(), env, "onecrypto", []string{"sop", "merge-certs", "served"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if !strings.Contains(errs.String(), "warning") {
		t.Errorf("no warning: %q", errs.String())
	}
	ring, err := openpgp.ReadCertificates(&out, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if sigs := ring[0].Primary.Signatures; len(sigs) > 8 || !hasRevocation(sigs) {
		t.Errorf("%d signatures on the primary key, revocation %v", len(sigs), hasRevocation(sigs))
	}
}

func hasRevocation(sigs []*packet.Signature) bool {
	for _, s := range sigs {
		if s.Type == packet.SigKeyRevocation {
			return true
		}
	}
	return false
}
