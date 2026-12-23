package bench

import (
	"crypto/x509"
	"testing"

	dpkcs7 "github.com/digitorus/pkcs7"
	spkcs7 "github.com/smallstep/pkcs7"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/policy"
)

func init() {
	// The other two libraries take their content cipher from a package variable;
	// their defaults are DES. Key transport is RSA PKCS #1 v1.5 in both.
	dpkcs7.ContentEncryptionAlgorithm = dpkcs7.EncryptionAlgorithmAES256CBC
	spkcs7.ContentEncryptionAlgorithm = spkcs7.EncryptionAlgorithmAES256CBC
}

// cmsLib is one library's four one-call operations, DER in and out.
type cmsLib struct {
	name    string
	sign    func(content []byte, id identity) ([]byte, error)
	verify  func(msg []byte) ([]byte, error)
	encrypt func(content []byte, to identity) ([]byte, error)
	decrypt func(msg []byte, to identity) ([]byte, error)
}

var cmsLibs = []cmsLib{
	{
		name: ours,
		// Without the signing-certificate attribute, which the others do not write.
		sign: func(content []byte, id identity) ([]byte, error) {
			return cms.SignBytes(content, []cms.Signer{{Certificate: id.cert, Key: id.key, SigningCertificate: cms.SigningCertificateNone}}, nil)
		},
		// The others check signatures and no certificate path.
		verify: func(msg []byte) ([]byte, error) {
			content, _, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true})
			return content, err
		},
		encrypt: func(content []byte, to identity) ([]byte, error) {
			return cms.EncryptBytes(content, []cms.Recipient{{Certificate: to.cert, PKCS1v15: true}}, &cms.EncryptOptions{Cipher: policy.AES256CBC})
		},
		decrypt: func(msg []byte, to identity) ([]byte, error) {
			content, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Certificate: to.cert, Key: to.key}}, &cms.DecryptOptions{AllowUnauthenticated: true})
			return content, err
		},
	},
	{
		name: "digitorus",
		sign: func(content []byte, id identity) ([]byte, error) {
			sd, err := dpkcs7.NewSignedData(content)
			if err != nil {
				return nil, err
			}
			sd.SetDigestAlgorithm(dpkcs7.OIDDigestAlgorithmSHA256)
			if err := sd.AddSigner(id.cert, id.key, dpkcs7.SignerInfoConfig{}); err != nil {
				return nil, err
			}
			return sd.Finish()
		},
		verify: func(msg []byte) ([]byte, error) {
			p, err := dpkcs7.Parse(msg)
			if err != nil {
				return nil, err
			}
			return p.Content, p.Verify()
		},
		encrypt: func(content []byte, to identity) ([]byte, error) {
			return dpkcs7.Encrypt(content, []*x509.Certificate{to.cert})
		},
		decrypt: func(msg []byte, to identity) ([]byte, error) {
			p, err := dpkcs7.Parse(msg)
			if err != nil {
				return nil, err
			}
			return p.Decrypt(to.cert, to.key)
		},
	},
	{
		name: "smallstep",
		sign: func(content []byte, id identity) ([]byte, error) {
			sd, err := spkcs7.NewSignedData(content)
			if err != nil {
				return nil, err
			}
			sd.SetDigestAlgorithm(spkcs7.OIDDigestAlgorithmSHA256)
			if err := sd.AddSigner(id.cert, id.key, spkcs7.SignerInfoConfig{}); err != nil {
				return nil, err
			}
			return sd.Finish()
		},
		verify: func(msg []byte) ([]byte, error) {
			p, err := spkcs7.Parse(msg)
			if err != nil {
				return nil, err
			}
			return p.Content, p.Verify()
		},
		encrypt: func(content []byte, to identity) ([]byte, error) {
			return spkcs7.Encrypt(content, []*x509.Certificate{to.cert})
		},
		decrypt: func(msg []byte, to identity) ([]byte, error) {
			p, err := spkcs7.Parse(msg)
			if err != nil {
				return nil, err
			}
			return p.Decrypt(to.cert, to.key)
		},
	},
}

var cmsSizes = []int{4 << 10, 16 << 20}

func TestCMS(t *testing.T) {
	content := data(100<<10 + 3)
	for _, writer := range cmsLibs {
		for _, id := range []identity{rsaID(), ecID()} {
			msg, err := writer.sign(content, id)
			ok(t, writer.name+" sign", err)
			for _, reader := range cmsLibs {
				got, err := reader.verify(msg)
				ok(t, reader.name+" verifies "+writer.name, err)
				same(t, reader.name, got, content)
			}
		}
		msg, err := writer.encrypt(content, rsaID())
		ok(t, writer.name+" encrypt", err)
		for _, reader := range cmsLibs {
			got, err := reader.decrypt(msg, rsaID())
			ok(t, reader.name+" decrypts "+writer.name, err)
			same(t, reader.name, got, content)
		}
	}
}

func BenchmarkCMS(b *testing.B) {
	ids := map[string]identity{"rsa2048": rsaID(), "p256": ecID()}
	for _, n := range cmsSizes {
		content := data(n)
		for _, kind := range []string{"rsa2048", "p256"} {
			id := ids[kind]
			var sign, verify []side
			// Every side reads the same message.
			msg := must(cmsLibs[0].sign(content, id))
			for _, l := range cmsLibs {
				sign = append(sign, side{l.name, func() error { _, err := l.sign(content, id); return err }})
				verify = append(verify, side{l.name, func() error { _, err := l.verify(msg); return err }})
			}
			versus(b, kind+"-sign-"+sizeName(n), n, sign...)
			versus(b, kind+"-verify-"+sizeName(n), n, verify...)
		}
		var encrypt, decrypt []side
		msg := must(cmsLibs[0].encrypt(content, rsaID()))
		for _, l := range cmsLibs {
			encrypt = append(encrypt, side{l.name, func() error { _, err := l.encrypt(content, rsaID()); return err }})
			decrypt = append(decrypt, side{l.name, func() error { _, err := l.decrypt(msg, rsaID()); return err }})
		}
		versus(b, "rsa2048-encrypt-"+sizeName(n), n, encrypt...)
		versus(b, "rsa2048-decrypt-"+sizeName(n), n, decrypt...)
	}
}
