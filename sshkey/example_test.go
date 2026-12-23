package sshkey_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/sshkey"
)

func ExampleIssueCertificate() {
	_, authority, _ := ed25519.GenerateKey(nil)
	user, _, _ := ed25519.GenerateKey(nil)
	key, _ := sshkey.NewPublicKey(user)
	cert, err := sshkey.IssueCertificate(key, authority, &sshkey.CertificateTemplate{
		CertType:    sshkey.UserCertificate,
		Serial:      1,
		KeyID:       "alice@example.com",
		Principals:  []string{"alice"},
		ValidBefore: time.Now().Add(8 * time.Hour),
		Extensions:  sshkey.StandardUserExtensions(),
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(cert.Type, cert.VerifySignature())
	// Output: ssh-ed25519-cert-v01@openssh.com <nil>
}

func ExampleRevocationList() {
	pub, _, _ := ed25519.GenerateKey(nil)
	key, _ := sshkey.NewPublicKey(pub)

	list := &sshkey.RevocationList{Version: 1}
	if err := list.RevokeKey(key, sshkey.SHA256Fingerprint); err != nil {
		fmt.Println(err)
		return
	}
	file, err := list.Marshal()
	if err != nil {
		fmt.Println(err)
		return
	}

	read, err := sshkey.ParseRevocationList(file, sshkey.RevocationLimits{})
	if err != nil {
		// Without the list, treat every key as possibly revoked.
		fmt.Println(err)
		return
	}
	fmt.Println(errors.Is(read.Check(key), sshkey.ErrRevoked))
	// Output: true
}

func ExamplePublicKey_VerifySignature() {
	pub, priv, _ := ed25519.GenerateKey(nil)
	key, _ := sshkey.NewPublicKey(pub)
	data := []byte("data")
	// A signature in the SSH wire form: the algorithm, then the value.
	signature := sshkey.AppendString(sshkey.AppendString(nil, sshkey.KeyTypeED25519), ed25519.Sign(priv, data))

	result, err := key.VerifySignature(data, signature, sshkey.SignatureAlgorithms(), nil, time.Time{})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(result.Algorithm, result.SecurityKey)
	// Output: ssh-ed25519 false
}

func ExampleParseStrictCertificate() {
	_, authority, _ := ed25519.GenerateKey(nil)
	key, _ := sshkey.NewPublicKey(authority.Public())
	issued, _ := sshkey.IssueCertificate(key, authority, &sshkey.CertificateTemplate{
		CertType:     sshkey.HostCertificate,
		Principals:   []string{"host.example.com"},
		NeverExpires: true,
	})

	cert, err := sshkey.ParseStrictCertificate(issued.Blob)
	if err != nil {
		fmt.Println(err)
		return
	}
	// The signature, then what only the caller knows: the authority it trusts,
	// the type, the name and the time.
	fmt.Println(cert.VerifySignature() == nil &&
		bytes.Equal(cert.SignatureKey.Blob, key.Blob) &&
		cert.CertType == sshkey.HostCertificate &&
		slices.Contains(cert.Principals, "host.example.com") &&
		cert.ValidAt(time.Now()) && len(cert.CriticalOptions) == 0)
	// Output: true
}

func ExampleParseDSAPublicKey() {
	// ParsePublicKey refuses DSA; old equipment is read by name.
	blob := sshkey.AppendString(nil, sshkey.KeyTypeDSA)
	_, err := sshkey.ParsePublicKey(blob)
	fmt.Println(errors.Is(err, onecrypto.ErrUnsupported))
	_, err = sshkey.ParseDSAPublicKey(blob)
	fmt.Println(errors.Is(err, onecrypto.ErrFormat))
	// Output:
	// true
	// true
}
