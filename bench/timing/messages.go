package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/policy"
)

// RSA PKCS #1 v1.5 key transport: a sender of an altered message must not learn
// from the time whether the padding of the encrypted key was good. The classes
// below take their RSA ciphertexts from whole messages: one spliced in from
// another message has good padding and the wrong key, and one with a bit
// flipped has bad padding.

type rsaRecipient struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

var recipient = sync.OnceValue(func() rsaRecipient {
	key := must(rsa.GenerateKey(rand.Reader, 2048))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Recipient"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key))
	return rsaRecipient{key, must(x509.ParseCertificate(der))}
})

// cmsMessage returns a message to the recipient and where its encrypted key, an
// OCTET STRING of 256 octets, lies.
func cmsMessage(cipher policy.Algorithm) (msg []byte, at int) {
	msg = must(cms.EncryptBytes(random(64), []cms.Recipient{{Certificate: recipient().cert, PKCS1v15: true}},
		&cms.EncryptOptions{Cipher: cipher}))
	header := []byte{0x04, 0x82, 0x01, 0x00}
	at = bytes.Index(msg, header)
	if at < 0 {
		panic("encrypted key not found")
	}
	return msg, at + len(header)
}

func cmsTargets(name string, cipher, shorter policy.Algorithm, want outcome) []target {
	open := func(msg []byte) error {
		r := recipient()
		_, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Certificate: r.cert, Key: r.key}}, &cms.DecryptOptions{AllowUnauthenticated: true})
		return err
	}
	make2 := func(donor policy.Algorithm) func() func(int) sample {
		return func() func(int) sample {
			msg, at := cmsMessage(cipher)
			if err := open(msg); err != nil {
				panic(err)
			}
			return eitherInput(len(msg), func(class int) []byte {
				altered := append([]byte(nil), msg...)
				other, where := cmsMessage(donor)
				copy(altered[at:at+256], other[where:])
				if class == 1 {
					altered[at+255] ^= 1
				}
				return altered
			}, open)
		}
	}
	return []target{
		{name: name + "/padding", classes: "good padding, wrong key / bad padding", want: want, build: make2(cipher)},
		{name: name + "/length", classes: "good padding, key of the wrong length / bad padding", want: want, build: make2(shorter)},
	}
}

// cmsMACTarget alters the MAC of AuthenticatedData, which ends the message.
func cmsMACTarget() target {
	return target{name: "cms-authenticated/mac", classes: "first MAC byte wrong / last MAC byte wrong", want: fails, build: func() func(int) sample {
		kek, id := random(32), []byte("kek")
		msg := must(cms.AuthenticateBytes(random(64), []cms.Recipient{{KEK: kek, KeyID: id}}, nil))
		verify := func(in []byte) error {
			_, err := cms.VerifyAuthenticated(io.Discard, bytes.NewReader(in), []cms.RecipientKey{{KEK: kek, KeyID: id}}, nil)
			return err
		}
		if err := verify(msg); err != nil {
			panic(err)
		}
		return eitherInput(len(msg), func(class int) []byte {
			altered := append([]byte(nil), msg...)
			if class == 0 {
				altered[len(altered)-32] ^= 1
			} else {
				altered[len(altered)-1] ^= 1
			}
			return altered
		}, verify)
	}}
}

var pgpRecipient = sync.OnceValue(func() openpgp.Keyring {
	return openpgp.Keyring{must(openpgp.Generate(&openpgp.GenerateOptions{
		UserIDs: []string{"Recipient <recipient@example.org>"}, Version: 4, Type: openpgp.RSA3072,
	}))}
})

// pgpMessage returns a message whose encrypted session key has all 3072 bits,
// so that any one can be spliced into any other, and where it lies.
func pgpMessage(format openpgp.MessageFormat) (msg []byte, at int) {
	for {
		msg = must(openpgp.EncryptBytes(random(64), pgpRecipient(), &openpgp.EncryptOptions{Format: format}))
		// RFC 9580 5.1: the algorithm octet (1, RSA), then the MPI's bit
		// count.
		if at = bytes.Index(msg[:40], []byte{1, 0x0c, 0x00}); at >= 0 {
			return msg, at + 3
		}
	}
}

func pgpTarget(name string, format openpgp.MessageFormat) target {
	return target{name: name + "/padding", classes: "good padding, wrong key / bad padding", want: fails, build: func() func(int) sample {
		open := func(msg []byte) error {
			_, _, err := openpgp.DecryptBytes(msg, pgpRecipient(), nil)
			return err
		}
		msg, at := pgpMessage(format)
		if err := open(msg); err != nil {
			panic(err)
		}
		return eitherInput(len(msg), func(class int) []byte {
			altered := append([]byte(nil), msg...)
			other, where := pgpMessage(format)
			copy(altered[at:at+384], other[where:])
			if class == 1 {
				altered[at+383] ^= 1
			}
			return altered
		}, open)
	}}
}

func messageTargets() []target {
	// With CBC a wrong key is found by the content's padding, which one time
	// in 256 looks right.
	all := cmsTargets("cms-rsa15-cbc", policy.AES256CBC, policy.AES128CBC, either)
	all = append(all, cmsTargets("cms-rsa15-gcm", policy.AES256GCM, policy.AES128GCM, fails)...)
	return append(all,
		cmsMACTarget(),
		pgpTarget("openpgp-rsa15-seipd1", openpgp.FormatSEIPD1),
		pgpTarget("openpgp-rsa15-seipd2", openpgp.FormatSEIPD2),
	)
}
