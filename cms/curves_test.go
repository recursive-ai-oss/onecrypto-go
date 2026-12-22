package cms_test

import (
	"bytes"
	"crypto"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

// curveKey reads a PKCS#8 key of testdata/curves.
func curveKey(t testing.TB, name string) crypto.PrivateKey {
	t.Helper()
	var info struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(read(t, "curves/"+name+".key"), &info); err != nil {
		t.Fatal(err)
	}
	var key crypto.PrivateKey
	var err error
	switch name {
	case "ed448", "x448":
		var raw []byte
		if _, err := asn1.Unmarshal(info.PrivateKey, &raw); err != nil {
			t.Fatal(err)
		}
		if name == "ed448" {
			return ed448.NewKeyFromSeed(raw)
		}
		key, err = x448.NewPrivateKey(raw)
	default:
		var ec struct {
			Version int
			Key     []byte
			Rest    []asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(info.PrivateKey, &ec); err != nil {
			t.Fatal(err)
		}
		curve := map[string]*brainpool.Curve{"bp256": brainpool.P256r1(), "bp384": brainpool.P384r1(), "bp512": brainpool.P512r1()}[name]
		key, err = brainpool.NewPrivateKey(curve, ec.Key)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestBrainpoolOpenSSL(t *testing.T) {
	content := read(t, "curves/content.txt")
	for _, name := range []string{"bp256", "bp384", "bp512"} {
		got, _, err := cms.VerifyBytes(read(t, "curves/"+name+"-signed.der"), sigOnly)
		if err != nil || !bytes.Equal(got, content) {
			t.Error(name, "verify:", err)
		}
		msg := read(t, "curves/"+name+"-enveloped.der")
		got, _, err = cms.DecryptBytes(msg, []cms.RecipientKey{{Key: curveKey(t, name)}}, nil)
		if err != nil || !bytes.Equal(got, content) {
			t.Error(name, "decrypt:", err)
		}
		other := map[string]string{"bp256": "bp384", "bp384": "bp512", "bp512": "bp256"}[name]
		if _, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Key: curveKey(t, other)}}, nil); !errors.Is(err, onecrypto.ErrDecryption) {
			t.Error(name, "wrong curve:", err)
		}
	}
}

func ed448Signer(t testing.TB) cms.Signer {
	return cms.Signer{Certificate: cert(t, "curves/ed448.cer"), Key: curveKey(t, "ed448").(ed448.PrivateKey)}
}

func TestEd448(t *testing.T) {
	content := read(t, "curves/content.txt")
	if got, _, err := cms.VerifyBytes(read(t, "curves/ed448.der"), sigOnly); err != nil || !bytes.Equal(got, content) {
		t.Fatal("OpenSSL message:", err)
	}
	s := ed448Signer(t)
	if h, err := s.DigestAlgorithm(); h != 0 || err != nil {
		t.Fatal(h, err)
	}
	if m, err := cms.MICAlg(s); m != "unknown" || err != nil {
		t.Fatal(m, err)
	}
	bare := s
	bare.NoSignedAttributes = true
	for name, signer := range map[string]cms.Signer{"attributes": s, "bare": bare} {
		for _, detached := range []bool{false, true} {
			msg, err := cms.SignBytes(content, []cms.Signer{signer}, &cms.SignOptions{Detached: detached})
			if err != nil {
				t.Fatal(name, err)
			}
			res := verified(t, msg, content, detached, name == "attributes")
			if res.Signers[0].DigestAlgorithm != policy.SHAKE256 || res.Signers[0].KeyAlgorithm != policy.Ed448 {
				t.Error(name, res.Signers[0].DigestAlgorithm, res.Signers[0].KeyAlgorithm)
			}
			changed := append([]byte{}, content...)
			changed[0] ^= 1
			if detached {
				if _, err := cms.VerifyDetached(bytes.NewReader(msg), bytes.NewReader(changed), sigOnly); !errors.Is(err, onecrypto.ErrTampered) {
					t.Error(name, "changed content:", err)
				}
			}
		}
	}
	// The digest in the signed attributes is SHAKE256 with 64 octets.
	sum := sha3.SumSHAKE256(content, 64)
	msg, err := cms.SignDigest(0, sum, []cms.Signer{s}, nil)
	if err != nil {
		t.Fatal(err)
	}
	verified(t, msg, content, true, false)
	if _, err := cms.SignDigest(0, sum[:32], []cms.Signer{s}, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("short digest:", err)
	}

	// Two-phase: the key signs the attributes themselves.
	prepared, err := cms.Prepare(bytes.NewReader(content), []cms.Signer{s}, nil)
	if err != nil {
		t.Fatal(err)
	}
	state, err := prepared.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var restored cms.Prepared
	if err := restored.UnmarshalBinary(state); err != nil {
		t.Fatal(err)
	}
	tbs := restored.ToBeSigned()[0]
	if tbs.Hash != 0 || tbs.Digest != nil {
		t.Error("ToBeSigned", tbs.Hash, tbs.Digest)
	}
	msg, err = restored.CompleteBytes(content, [][]byte{ed448.Sign(curveKey(t, "ed448").(ed448.PrivateKey), tbs.Data)})
	if err != nil {
		t.Fatal(err)
	}
	isDER(t, msg)
	verified(t, msg, content, false, false)

	msg, err = cms.Countersign(msg, 0, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := verified(t, msg, content, false, false); !res.Signers[0].Countersignatures[0].SignatureValid {
		t.Error(res.Signers[0].Countersignatures[0].SignatureError)
	}
}

func TestX448Recipient(t *testing.T) {
	content := read(t, "curves/content.txt")
	c := cert(t, "curves/x448.cer")
	key := cms.RecipientKey{Certificate: c, Key: curveKey(t, "x448")}
	for _, cipher := range writtenCiphers {
		msg, err := cms.EncryptBytes(content, []cms.Recipient{{Certificate: c}}, &cms.EncryptOptions{Cipher: cipher})
		if err != nil {
			t.Fatal(cipher, err)
		}
		open(t, msg, content, key)
	}
}
