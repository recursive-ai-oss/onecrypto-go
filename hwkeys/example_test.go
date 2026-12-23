package hwkeys_test

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"slices"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/hwkeys"
)

// Sign a message with the key of a smartcard, for the certificate the card
// holds. It has no expected output because it needs a card.
func Example() {
	module, err := hwkeys.LoadModule("/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so")
	if err != nil {
		log.Fatal(err)
	}
	defer module.Close()
	slot, err := module.FindSlot("") // the only card there is
	if err != nil {
		log.Fatal(err)
	}
	session, err := slot.OpenSession(nil)
	if err != nil {
		log.Fatal(err)
	}
	defer session.Close()
	pin := []byte(os.Getenv("TOKEN_PIN"))
	if err := session.Login(pin); err != nil {
		log.Fatal(err)
	}
	clear(pin)

	// A card often holds its issuers' certificates too, and more than one of
	// its own. Pick by what the certificate is for.
	found, err := session.Certificates(hwkeys.Query{})
	if err != nil {
		log.Fatal(err)
	}
	i := slices.IndexFunc(found, func(c hwkeys.Certificate) bool {
		return c.Certificate != nil && !c.Certificate.IsCA && c.Certificate.KeyUsage&x509.KeyUsageDigitalSignature != 0
	})
	if i < 0 {
		log.Fatal("no certificate for signing on the card")
	}
	cert := found[i].Certificate
	key, err := session.FindKey(cert)
	if err != nil {
		log.Fatal(err)
	}
	err = cms.Sign(os.Stdout, bytes.NewReader([]byte("hello")), []cms.Signer{{Certificate: cert, Key: key}}, nil)
	if err != nil {
		log.Fatal(err)
	}
}

// Sign with a certificate of the Windows certificate store or the macOS
// keychain. It has no expected output because it needs one.
func ExampleOSCertificates() {
	opts := &hwkeys.OSKeyOptions{AllowPrompt: true} // a smartcard asks for its PIN
	certificates, err := hwkeys.OSCertificates(opts)
	if err != nil {
		log.Fatal(err)
	}
	i := slices.IndexFunc(certificates, func(c *x509.Certificate) bool {
		return c.Subject.CommonName == "Jane Doe" && c.KeyUsage&x509.KeyUsageDigitalSignature != 0
	})
	if i < 0 {
		log.Fatal("no such certificate")
	}
	key, err := hwkeys.FindOSKey(certificates[i], opts)
	if err != nil {
		log.Fatal(err)
	}
	defer key.Close()
	err = cms.Sign(os.Stdout, bytes.NewReader([]byte("hello")), []cms.Signer{{Certificate: certificates[i], Key: key}}, nil)
	if err != nil {
		log.Fatal(err)
	}
}

// Decrypt a message with a card that has no raw RSA, as many have none. It has
// no expected output because it needs a card.
func ExampleSessionOptions() {
	// 32 random bytes, made once and kept as secret as a password: every
	// program that reads mail with this card, at any time, is given the same.
	secret, err := os.ReadFile("stand-in.secret")
	if err != nil {
		log.Fatal(err)
	}
	module, err := hwkeys.LoadModule("/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so")
	if err != nil {
		log.Fatal(err)
	}
	defer module.Close()
	slot, err := module.FindSlot("")
	if err != nil {
		log.Fatal(err)
	}
	session, err := slot.OpenSession(&hwkeys.SessionOptions{StandInSecret: secret})
	if err != nil {
		log.Fatal(err)
	}
	defer session.Close()
	pin := []byte(os.Getenv("TOKEN_PIN"))
	if err := session.Login(pin); err != nil {
		log.Fatal(err)
	}
	clear(pin)

	pemBytes, err := os.ReadFile("mail.pem") // the certificate mail is sent to
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		log.Fatal("no certificate in mail.pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	key, err := session.FindKey(cert)
	if err != nil {
		log.Fatal(err)
	}
	// The plaintext of a CBC message has no integrity of its own; the option
	// accepts that, as reading mail has to.
	_, err = cms.Decrypt(os.Stdout, os.Stdin, []cms.RecipientKey{{Certificate: cert, Key: key}},
		&cms.DecryptOptions{AllowUnauthenticated: true})
	if err != nil {
		log.Fatal(err)
	}
}

// Sign a message with the key that Windows or macOS holds for a certificate. It
// has no expected output because it needs such a key.
func ExampleFindOSKey() {
	data, err := os.ReadFile("signer.cer")
	if err != nil {
		log.Fatal(err)
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		log.Fatal(err)
	}
	key, err := hwkeys.FindOSKey(cert, nil)
	if errors.Is(err, hwkeys.ErrKeyNotFound) {
		log.Fatal("this computer does not hold the certificate's key")
	} else if err != nil {
		log.Fatal(err)
	}
	defer key.Close()
	err = cms.Sign(os.Stdout, bytes.NewReader([]byte("hello")), []cms.Signer{{Certificate: cert, Key: key}}, nil)
	if err != nil {
		log.Fatal(err)
	}
}
