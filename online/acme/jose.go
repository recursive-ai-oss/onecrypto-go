package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
)

var b64 = base64.RawURLEncoding

// publicJWK returns the JSON Web Key of pub in the canonical form of RFC 7638,
// which is also what the thumbprint covers, with the signature algorithm used
// with it (RFC 7518 3.1, RFC 8037 3.1).
func publicJWK(pub crypto.PublicKey) (jwk []byte, alg string, hash crypto.Hash, err error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, "", 0, enroll.Unsupported("acme: an RSA key needs at least 2048 bits")
		}
		var e [8]byte
		binary.BigEndian.PutUint64(e[:], uint64(k.E))
		i := 0
		for i < len(e)-1 && e[i] == 0 {
			i++
		}
		return []byte(`{"e":"` + b64.EncodeToString(e[i:]) + `","kty":"RSA","n":"` + b64.EncodeToString(k.N.Bytes()) + `"}`),
			"RS256", crypto.SHA256, nil
	case *ecdsa.PublicKey:
		var name string
		switch k.Curve {
		case elliptic.P256():
			name, alg, hash = "P-256", "ES256", crypto.SHA256
		case elliptic.P384():
			name, alg, hash = "P-384", "ES384", crypto.SHA384
		case elliptic.P521():
			name, alg, hash = "P-521", "ES512", crypto.SHA512
		default:
			return nil, "", 0, enroll.Unsupported("acme: the account key is on a curve ACME has no name for")
		}
		e, err := k.ECDH()
		if err != nil {
			return nil, "", 0, enroll.Unsupported("acme: the account key is not a usable point")
		}
		point := e.Bytes()[1:]
		n := len(point) / 2
		return []byte(`{"crv":"` + name + `","kty":"EC","x":"` + b64.EncodeToString(point[:n]) + `","y":"` +
			b64.EncodeToString(point[n:]) + `"}`), alg, hash, nil
	case ed25519.PublicKey:
		return []byte(`{"crv":"Ed25519","kty":"OKP","x":"` + b64.EncodeToString(k) + `"}`), "EdDSA", 0, nil
	}
	return nil, "", 0, enroll.Unsupported("acme: the account key must be RSA, ECDSA P-256, P-384 or P-521, or Ed25519")
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of a public key in
// base64url, the part of a key authorization that names the account.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	jwk, _, _, err := publicJWK(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(jwk)
	return b64.EncodeToString(sum[:]), nil
}

type protectedHeader struct {
	Alg   string          `json:"alg"`
	KID   string          `json:"kid,omitempty"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
	Nonce string          `json:"nonce,omitempty"`
	URL   string          `json:"url"`
}

type flattened struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// signJWS signs payload in the flattened serialization (RFC 8555 6.2). With
// a key identifier kid the header names the account, without one it carries
// the key.
func signJWS(key crypto.Signer, kid, nonce, url string, payload []byte) ([]byte, error) {
	if key == nil {
		return nil, enroll.Unsupported("acme: no account key")
	}
	jwk, alg, hash, err := publicJWK(key.Public())
	if err != nil {
		return nil, err
	}
	h := protectedHeader{Alg: alg, KID: kid, Nonce: nonce, URL: url}
	if kid == "" {
		h.JWK = jwk
	}
	header, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	msg := flattened{Protected: b64.EncodeToString(header), Payload: b64.EncodeToString(payload)}
	message := []byte(msg.Protected + "." + msg.Payload)
	input := message
	switch hash {
	case crypto.SHA256:
		sum := sha256.Sum256(input)
		input = sum[:]
	case crypto.SHA384:
		sum := sha512.Sum384(input)
		input = sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512(input)
		input = sum[:]
	}
	sig, err := msgsign.Sign(key, rand.Reader, message, input, hash)
	if err != nil {
		return nil, err
	}
	// A faulty or hostile token or agent must not pass off anything else.
	if !sigcheck.Verify(key.Public(), input, sig, hash) {
		return nil, errs.New(errs.ErrTampered, "acme: the signature from the key does not verify")
	}
	if k, ok := key.Public().(*ecdsa.PublicKey); ok {
		if sig, err = fixedSignature(sig, (k.Curve.Params().BitSize+7)/8); err != nil {
			return nil, err
		}
	}
	msg.Signature = b64.EncodeToString(sig)
	return json.Marshal(msg)
}

// fixedSignature turns a DER ECDSA signature into R and S, each as long as
// the field (RFC 7518 3.4).
func fixedSignature(sig []byte, size int) ([]byte, error) {
	var v struct{ R, S asn1.RawValue }
	bad := enroll.Unsupported("acme: the key returned a signature that cannot be read")
	if rest, err := asn1.Unmarshal(sig, &v); err != nil || len(rest) != 0 {
		return nil, bad
	}
	out := make([]byte, 2*size)
	for i, n := range []asn1.RawValue{v.R, v.S} {
		b := n.Bytes
		for len(b) > 0 && b[0] == 0 {
			b = b[1:]
		}
		if n.Tag != asn1.TagInteger || len(b) > size {
			return nil, bad
		}
		copy(out[(i+1)*size-len(b):], b)
	}
	return out, nil
}

// bindAccount is the external account binding (RFC 8555 7.3.4): the account
// key signed with the MAC key the authority gave out.
func bindAccount(key crypto.PublicKey, kid string, macKey []byte, url string) (json.RawMessage, error) {
	jwk, _, _, err := publicJWK(key)
	if err != nil {
		return nil, err
	}
	header, err := json.Marshal(protectedHeader{Alg: "HS256", KID: kid, URL: url})
	if err != nil {
		return nil, err
	}
	msg := flattened{Protected: b64.EncodeToString(header), Payload: b64.EncodeToString(jwk)}
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte(msg.Protected + "." + msg.Payload))
	msg.Signature = b64.EncodeToString(mac.Sum(nil))
	return json.Marshal(msg)
}
