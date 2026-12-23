package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

func TestSecurityKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	blob := sshkey.AppendString(sshkey.AppendString(sshkey.AppendString(nil, sshkey.KeyTypeSKED25519), []byte(pub)), "ssh:")
	key, err := sshkey.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}

	// PROTOCOL.sshsig 3, then PROTOCOL.u2f.
	h := sha512.Sum512([]byte("message"))
	data := []byte(magic)
	for _, s := range []string{"file", "", "sha512", string(h[:])} {
		data = sshkey.AppendString(data, s)
	}
	app, m := sha256.Sum256([]byte("ssh:")), sha256.Sum256(data)
	signed := append(append(app[:], 1, 0, 0, 0, 3), m[:]...)
	value := sshkey.AppendString(sshkey.AppendString(nil, sshkey.KeyTypeSKED25519), ed25519.Sign(priv, signed))
	value = binary.BigEndian.AppendUint32(append(value, 1), 3)
	sig := append([]byte(magic), 0, 0, 0, version)
	for _, s := range [][]byte{blob, []byte("file"), nil, []byte("sha512"), value} {
		sig = sshkey.AppendString(sig, s)
	}

	signers, err := ParseAllowedSigners(append([]byte("alice "), key.MarshalAuthorizedKey()...))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(opts *VerifyOptions) (*Result, error) {
		return Verify(sig, bytes.NewReader([]byte("message")), "file", "alice", signers, opts)
	}
	res, err := verify(nil)
	if err != nil || !res.Details.UserPresent || res.Details.UserVerified || res.Details.Counter != 3 {
		t.Fatal(err)
	}

	revoked := &sshkey.RevocationList{}
	if _, err := verify(&VerifyOptions{Revoked: revoked}); err != nil {
		t.Fatal(err)
	}
	if err := revoked.RevokeKey(key, sshkey.WholeKey); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(&VerifyOptions{Revoked: revoked}); !errors.Is(err, sshkey.ErrRevoked) {
		t.Fatal(err)
	}

	sig[len(sig)-1] ^= 1
	if _, err := verify(nil); !errors.Is(err, errs.ErrTampered) {
		t.Fatal(err)
	}
}
