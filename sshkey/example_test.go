package sshkey_test

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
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

func ExampleCertificate_Check() {
	_, authority, _ := ed25519.GenerateKey(nil)
	trusted, _ := sshkey.NewPublicKey(authority.Public())
	public, _, _ := ed25519.GenerateKey(nil)
	user, _ := sshkey.NewPublicKey(public)
	source, _ := sshkey.SourceAddressOption("192.0.2.0/24")
	issued, _ := sshkey.IssueCertificate(user, authority, &sshkey.CertificateTemplate{
		CertType:        sshkey.UserCertificate,
		Principals:      []string{"alice"},
		NeverExpires:    true,
		CriticalOptions: []sshkey.Option{source},
	})

	// What a server has: the certificate as the client sent it.
	cert, err := sshkey.ParseStrictCertificate(issued.Blob)
	if err != nil {
		fmt.Println(err)
		return
	}
	options := &sshkey.CheckOptions{
		Authorities:   []*sshkey.PublicKey{trusted},
		CertType:      sshkey.UserCertificate,
		Principal:     "alice",
		ClientAddress: netip.MustParseAddr("192.0.2.7"),
		// From ParseRevocationList; an empty list revokes nothing.
		Revoked: &sshkey.RevocationList{},
	}
	result, err := cert.Check(options)
	if err != nil {
		fmt.Println(err)
		return
	}
	// The client must still prove that it holds result.Certificate.Key.
	fmt.Println(result.Certificate.Key.Equal(user), result.RevocationChecked)

	options.ClientAddress = netip.MustParseAddr("198.51.100.1")
	_, err = cert.Check(options)
	fmt.Println(err)
	// Output:
	// true true
	// sshkey: the certificate does not allow the client's address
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
