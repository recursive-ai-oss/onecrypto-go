package hwkeys_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"log"
	"os"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/hwkeys"
)

// Sign a message with a key that stays in its token. It has no expected output
// because it needs a token.
func Example() {
	module, err := hwkeys.Load("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer module.Close()
	slot, err := module.Token("signing token")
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
	key, err := session.Key(hwkeys.Query{Label: "signing key"})
	if err != nil {
		log.Fatal(err)
	}
	certificates, err := session.Certificates(hwkeys.Query{ID: key.Info().ID})
	if err != nil || len(certificates) == 0 {
		log.Fatal("no certificate for the key: ", err)
	}
	signer := certificates[0].Certificate
	err = cms.Sign(os.Stdout, bytes.NewReader([]byte("hello")), []cms.Signer{{Certificate: signer, Key: key}}, nil)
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
