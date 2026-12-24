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

// A certificate that a bound keeps from being judged is reported as that.
func TestSOPEncryptLimitReached(t *testing.T) {
	s := shell{t, t.TempDir()}
	cert := s.run(0, s.run(0, nil, "sop", "generate-key", "--no-armor", "bob <bob@example.org>"), "sop", "extract-cert", "--no-armor")
	list, err := packet.Parse(cert, policy.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	ring, err := openpgp.ParseCertificates(cert, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	bound := ring[0].UserIDs[0].Signatures[0]
	var out []byte
	for i, f := range list {
		if out, err = packet.AppendPacket(out, f.Packet); err != nil {
			t.Fatal(err)
		}
		for j := 0; i == 0 && j <= 32; j++ {
			// A new value: a copy would be written with the bytes it was read from.
			s := bound
			forged := packet.Signature{Version: s.Version, Type: packet.SigKeyRevocation, Algorithm: s.Algorithm, Hash: s.Hash, Salt: s.Salt,
				Hashed: s.Hashed, Unhashed: s.Unhashed, MPIs: s.MPIs, Raw: s.Raw, HashPrefix: [2]byte{byte(j), ^s.HashPrefix[1]}}
			if out, err = packet.AppendPacket(out, &forged); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.file("bob.cert", out)
	var stdout, stderr bytes.Buffer
	env := &environment{stdin: strings.NewReader("text"), stdout: &stdout, stderr: &stderr, dir: s.dir,
		getenv: func(string) (string, bool) { return "", false }}
	code := run(context.Background(), env, "onecrypto", []string{"sop", "encrypt", "bob.cert"})
	if code != exitCertCannotEncrypt || !strings.Contains(stderr.String(), "limit") {
		t.Error(code, stderr.String())
	}
}
