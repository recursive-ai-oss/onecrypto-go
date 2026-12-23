package sshkey

import (
	"bytes"
	"crypto"
	//lint:ignore SA1019 legacy DSA keys are read, never made
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/policy"
)

// The signature algorithms whose names differ from the key types. For the other
// keys the algorithm name is the key type.
const (
	SignatureRSASHA256 = "rsa-sha2-256"
	SignatureRSASHA512 = "rsa-sha2-512"
	// SignatureWebAuthn is a signature by a KeyTypeSKECDSA key made through a
	// browser (PROTOCOL.u2f, "webauthn signatures").
	SignatureWebAuthn = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
)

// Limits on a signature blob. A WebAuthn signature carries the client data.
const (
	maxSignatureBlob = 128 << 10
	minRSABits       = 1024
)

// The flags of the authenticator data (W3C WebAuthn 6.1).
const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttestedData = 0x40
	flagExtensions   = 0x80
)

// SignatureAlgorithms returns the names of the algorithms in current use,
// security keys included. It leaves out "ssh-rsa", which signs with SHA-1, and
// "ssh-dss": a caller who needs one of them names it.
func SignatureAlgorithms() []string {
	return []string{
		KeyTypeED25519, SignatureRSASHA512, SignatureRSASHA256,
		KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeECDSAP521,
		KeyTypeSKED25519, KeyTypeSKECDSA, SignatureWebAuthn,
	}
}

// SignatureResult describes a signature that verified.
type SignatureResult struct {
	// Algorithm is the name in the signature.
	Algorithm string
	// SecurityKey says that a security key signed. The fields below are set
	// only then.
	SecurityKey bool
	// UserPresent says that the key was touched and UserVerified that its
	// holder proved who they are, by a PIN or a finger. Neither is required by
	// the check: the caller applies its own rule.
	UserPresent, UserVerified bool
	// Flags and Counter are those of the authenticator data.
	Flags   byte
	Counter uint32
	// Origin is the web origin of a WebAuthn signature. It is not checked
	// against anything: the caller decides which origins to accept.
	Origin string
	// CrossOrigin is the crossOrigin member of the WebAuthn client data: the
	// signature was asked for in a frame of another origin than its ancestors.
	// It is reported, not refused.
	CrossOrigin bool
	// Extensions is the extension data of a WebAuthn signature.
	Extensions []byte
	// Warnings lists the legacy algorithms used: the decisions of the policy
	// that are not Accepted.
	Warnings []policy.Decision
}

var (
	errBadSignature  = errs.New(errs.ErrTampered, "sshkey: the signature does not verify")
	errNotNamed      = errs.New(errs.ErrPolicy, "sshkey: the signature algorithm is not among those allowed")
	errWrongKeyAlg   = errs.New(errs.ErrTampered, "sshkey: the signature algorithm does not belong to the key")
	errNoSuchKey     = errs.New(errs.ErrWrongKey, "sshkey: no key to verify with")
	errSignatureForm = errs.New(errs.ErrFormat, "sshkey: malformed signature")
)

// keyTypeOf is the type of the keys that make signatures of an algorithm, or
// empty for a name that is not known.
func keyTypeOf(algorithm string) string {
	switch algorithm {
	case KeyTypeRSA, SignatureRSASHA256, SignatureRSASHA512:
		return KeyTypeRSA
	case SignatureWebAuthn:
		return KeyTypeSKECDSA
	case KeyTypeED25519, KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeECDSAP521,
		KeyTypeSKED25519, KeyTypeSKECDSA, KeyTypeDSA:
		return algorithm
	}
	return ""
}

// VerifySignature checks that signature, a signature in the SSH wire form
// (the algorithm name and then the value), is by this key over data.
//
// algorithms names the algorithms the caller accepts; an empty list accepts
// none. [SignatureAlgorithms] is the usual choice. Certificate type names are
// not signature algorithms. A nil policy means policy.Standard, which judges
// the key; it may refuse a legacy algorithm even when it is named. The policy,
// and so the warnings, are judged at the time at; the zero time means now.
//
// An algorithm that is not named gives an error matching
// onecrypto.ErrPolicy, one that is not known onecrypto.ErrUnsupported, a
// malformed signature onecrypto.ErrFormat, and a signature that does not verify
// or is by another kind of key onecrypto.ErrTampered.
//
// For a security key a nil error does not say that anybody touched it: see
// [SignatureResult.UserPresent].
func (k *PublicKey) VerifySignature(data, signature []byte, algorithms []string, p *policy.Policy, at time.Time) (*SignatureResult, error) {
	if k == nil || k.key == nil {
		return nil, errNoSuchKey
	}
	if len(signature) > maxSignatureBlob {
		return nil, errs.New(errs.ErrLimit, "sshkey: signature too large")
	}
	r := NewReader(signature)
	algorithm, err := r.text()
	if err != nil {
		return nil, errSignatureForm
	}
	want := keyTypeOf(algorithm)
	if want == "" {
		return nil, unsupported("signature algorithm")
	}
	if !slices.Contains(algorithms, algorithm) {
		return nil, errNotNamed
	}
	if want != k.Type {
		return nil, errWrongKeyAlg
	}
	if p == nil {
		p = stdpolicy.Get()
	}
	res := &SignatureResult{Algorithm: algorithm}
	judge := func(d policy.Decision) error {
		if d.Verdict != policy.Accepted {
			res.Warnings = append(res.Warnings, d)
		}
		return d.Err()
	}
	if at.IsZero() {
		at = time.Now()
	}
	if pub, ok := k.key.(*dsa.PublicKey); ok {
		if err := judge(p.Check(policy.DSA, policy.UseVerify, at)); err != nil {
			return nil, err
		}
		value, err := r.Bytes()
		if err != nil || r.Len() != 0 || len(value) != 40 {
			return nil, errSignatureForm
		}
		// RFC 4253 6.6: r and s of 160 bits each, over SHA-1.
		digest := sha1.Sum(data)
		if !dsa.Verify(pub, digest[:], new(big.Int).SetBytes(value[:20]), new(big.Int).SetBytes(value[20:])) {
			return nil, errBadSignature
		}
		return res, nil
	}
	if pub, ok := k.key.(*rsa.PublicKey); ok {
		if n := pub.N.BitLen(); n < minRSABits || n > maxRSABits {
			return nil, unsupported("RSA key size")
		}
	}
	if err := judge(p.CheckKey(k.key, policy.UseVerify, at)); err != nil {
		return nil, err
	}
	value, err := r.Bytes()
	if err != nil {
		return nil, errSignatureForm
	}
	switch k.Type {
	case KeyTypeSKED25519, KeyTypeSKECDSA:
		if data, err = k.securityKeyData(res, r, data); err != nil {
			return nil, err
		}
	}
	if r.Len() != 0 {
		return nil, errSignatureForm
	}
	switch pub := k.key.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, data, value) {
			return nil, errBadSignature
		}
	case *rsa.PublicKey:
		var h crypto.Hash
		var digest []byte
		switch algorithm {
		case SignatureRSASHA256:
			d := sha256.Sum256(data)
			h, digest = crypto.SHA256, d[:]
		case SignatureRSASHA512:
			d := sha512.Sum512(data)
			h, digest = crypto.SHA512, d[:]
		default:
			if err := judge(p.Check(policy.SHA1, policy.UseVerify, at)); err != nil {
				return nil, err
			}
			d := sha1.Sum(data)
			h, digest = crypto.SHA1, d[:]
		}
		// Some senders drop the leading zeros of the number.
		if n := pub.Size(); len(value) < n {
			value = append(make([]byte, n-len(value), n), value...)
		}
		if rsa.VerifyPKCS1v15(pub, h, digest, value) != nil {
			return nil, errBadSignature
		}
	case *ecdsa.PublicKey:
		v := NewReader(value)
		rb, err1 := v.Mpint()
		sb, err2 := v.Mpint()
		if err1 != nil || err2 != nil || v.Len() != 0 || len(rb) > 66 || len(sb) > 66 {
			return nil, errSignatureForm
		}
		var sig der.Builder
		sig.Sequence(func(b *der.Builder) {
			b.BigInt(new(big.Int).SetBytes(rb))
			b.BigInt(new(big.Int).SetBytes(sb))
		})
		encoded, err := sig.Bytes()
		if err != nil {
			return nil, errSignatureForm
		}
		// RFC 5656 6.2.1: the hash is chosen by the size of the curve.
		var digest []byte
		switch bits := pub.Curve.Params().BitSize; {
		case bits <= 256:
			d := sha256.Sum256(data)
			digest = d[:]
		case bits <= 384:
			d := sha512.Sum384(data)
			digest = d[:]
		default:
			d := sha512.Sum512(data)
			digest = d[:]
		}
		if !ecdsa.VerifyASN1(pub, digest, encoded) {
			return nil, errBadSignature
		}
	default:
		return nil, unsupported("key type")
	}
	return res, nil
}

// securityKeyData reads what follows the value of a security key signature and
// returns what the authenticator signed (PROTOCOL.u2f).
func (k *PublicKey) securityKeyData(res *SignatureResult, r *Reader, data []byte) ([]byte, error) {
	flags, err1 := r.Byte()
	counter, err2 := r.Uint32()
	if err1 != nil || err2 != nil {
		return nil, errSignatureForm
	}
	res.SecurityKey, res.Flags, res.Counter = true, flags, counter
	res.UserPresent = flags&flagUserPresent != 0
	res.UserVerified = flags&flagUserVerified != 0
	message := sha256.Sum256(data)
	var extensions []byte
	if res.Algorithm == SignatureWebAuthn {
		origin, err1 := r.text()
		clientData, err2 := r.Bytes()
		ext, err3 := r.Bytes()
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, errSignatureForm
		}
		// An assertion carries no attested credential data (WebAuthn 6.1).
		if flags&flagAttestedData != 0 || (flags&flagExtensions != 0) != (len(ext) != 0) {
			return nil, errSignatureForm
		}
		crossOrigin, err := checkClientData(clientData, data, origin)
		if err != nil {
			return nil, err
		}
		res.Origin, res.CrossOrigin, res.Extensions = origin, crossOrigin, bytes.Clone(ext)
		extensions = ext
		message = sha256.Sum256(clientData)
	}
	application := sha256.Sum256([]byte(k.application))
	signed := append(application[:], flags, byte(counter>>24), byte(counter>>16), byte(counter>>8), byte(counter))
	signed = append(signed, extensions...)
	return append(signed, message[:]...), nil
}

// jsonString writes s as WebAuthn 5.8.1.2 (CCDToString) does.
func jsonString(s string) string {
	b := []byte{'"'}
	for _, c := range s {
		switch {
		case c == '"' || c == '\\':
			b = append(b, '\\', byte(c))
		case c < 0x20:
			b = fmt.Appendf(b, `\u%04x`, c)
		default:
			b = utf8.AppendRune(b, c)
		}
	}
	return string(append(b, '"'))
}

// checkClientData applies the limited verification of WebAuthn 5.8.1.2: the
// client data starts with the type, the challenge and the origin, in that
// order. It must also be one JSON object that names no member twice, names
// compared exactly. It returns the crossOrigin member, false when absent.
func checkClientData(clientData, data []byte, origin string) (crossOrigin bool, err error) {
	bad := errs.New(errs.ErrTampered, "sshkey: the WebAuthn client data is not for this signature")
	if !utf8.Valid(clientData) || !utf8.ValidString(origin) {
		return false, bad
	}
	prefix := `{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(data) +
		`","origin":` + jsonString(origin)
	rest, ok := strings.CutPrefix(string(clientData), prefix)
	if !ok || rest == "" || rest[0] != ',' && rest[0] != '}' || !json.Valid(clientData) {
		return false, bad
	}
	d := json.NewDecoder(bytes.NewReader(clientData))
	if _, err := d.Token(); err != nil {
		return false, bad
	}
	seen := map[string]bool{}
	for d.More() {
		name, err := d.Token()
		s, isName := name.(string)
		if err != nil || !isName || seen[s] {
			return false, bad
		}
		seen[s] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false, bad
		}
		if s == "crossOrigin" {
			// WebAuthn 5.8.1: a boolean.
			switch string(value) {
			case "true":
				crossOrigin = true
			case "false":
			default:
				return false, bad
			}
		}
	}
	return crossOrigin, nil
}
