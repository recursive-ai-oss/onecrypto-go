// Package sshsig makes and checks SSH signatures of files and messages, the
// format of "ssh-keygen -Y" (OpenSSH PROTOCOL.sshsig), with allowed signers
// files and certificate authorities.
//
// Every signature belongs to a namespace, such as "file" or "git", which keeps
// a signature made for one purpose from being accepted for another. Every check
// names the namespace it wants.
//
//	sig, err := sshsig.Sign(message, signer, "file", nil)
//	// ...
//	signers, err := sshsig.ParseAllowedSigners(data)
//	// ...
//	result, err := sshsig.Verify(sig, message, "file", "alice@example.com", signers, nil)
//
// Signatures by Ed25519, ECDSA and RSA keys are made and verified, and those of
// security keys, in their WebAuthn form too, are verified. As with
// "ssh-keygen -Y verify", a security key need not have been touched:
// [Result.Details] says whether it was.
//
// This library has not had an independent security audit.
package sshsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

const (
	magic     = "SSHSIG"
	version   = 1
	beginLine = "-----BEGIN SSH SIGNATURE-----"
	endLine   = "-----END SSH SIGNATURE-----"
	// Bounds an armored signature: room for a certificate and the largest RSA
	// keys and signatures.
	maxSignature = 256 << 10
	rsaSHA256    = "rsa-sha2-256"
	rsaSHA512    = "rsa-sha2-512"
	columns      = 70
)

func malformed(what string) error { return errs.New(errs.ErrFormat, "sshsig: malformed "+what) }

func unsupported(what string) error {
	return errs.New(errs.ErrUnsupported, "sshsig: unsupported "+what)
}

var (
	errSignature = errs.New(errs.ErrTampered, "sshsig: the signature does not verify")
	errNamespace = errs.New(errs.ErrPolicy, "sshsig: the signature is for another namespace")
)

// Signature is a parsed signature. Parsing verifies nothing.
type Signature struct {
	// PublicKey is the key that says it signed.
	PublicKey *sshkey.PublicKey
	// Certificate is set when the signature carries a certificate; PublicKey is
	// then the certified key.
	Certificate *sshkey.Certificate
	Namespace   string
	// Reserved is covered by the signature and otherwise ignored.
	Reserved []byte
	// HashAlgorithm is "sha256" or "sha512", the hash of the message.
	HashAlgorithm string
	// Algorithm is the signature algorithm, such as "ssh-ed25519".
	Algorithm string
	// Blob is the signature as SSH encodes it: the algorithm and the value.
	Blob []byte
}

func newHash(name string) (crypto.Hash, bool) {
	switch name {
	case "sha256":
		return crypto.SHA256, true
	case "sha512":
		return crypto.SHA512, true
	}
	return 0, false
}

// Parse reads a signature, armored or binary.
func Parse(data []byte) (*Signature, error) {
	if len(data) > maxSignature {
		return nil, errs.New(errs.ErrLimit, "sshsig: signature too large")
	}
	if !bytes.HasPrefix(data, []byte(magic)) {
		var err error
		if data, err = dearmor(data); err != nil {
			return nil, err
		}
	}
	data = bytes.Clone(data)
	rest, ok := bytes.CutPrefix(data, []byte(magic))
	if !ok {
		return nil, malformed("signature")
	}
	r := sshkey.NewReader(rest)
	v, err := r.Uint32()
	if err != nil {
		return nil, malformed("signature")
	}
	if v != version {
		return nil, unsupported("signature version")
	}
	var fields [5][]byte
	for i := range fields {
		if fields[i], err = r.Bytes(); err != nil {
			return nil, malformed("signature")
		}
	}
	if r.Len() != 0 {
		return nil, malformed("signature: data after the end")
	}
	s := &Signature{Namespace: string(fields[1]), Reserved: fields[2], HashAlgorithm: string(fields[3]), Blob: fields[4]}
	if s.Namespace == "" {
		return nil, malformed("signature: empty namespace")
	}
	if _, ok := newHash(s.HashAlgorithm); !ok {
		return nil, unsupported("hash algorithm")
	}
	inner := sshkey.NewReader(s.Blob)
	algorithm, err1 := inner.Bytes()
	_, err2 := inner.Bytes()
	if err1 != nil || err2 != nil {
		return nil, malformed("signature value")
	}
	s.Algorithm = string(algorithm)
	// A security key signature has more after the value, read when verified.
	if inner.Len() != 0 && !strings.HasPrefix(s.Algorithm, "sk-") && s.Algorithm != sshkey.SignatureWebAuthn {
		return nil, malformed("signature value")
	}
	typ, err := sshkey.NewReader(fields[0]).Bytes()
	if err != nil {
		return nil, malformed("public key")
	}
	if strings.Contains(string(typ), "-cert-") {
		if s.Certificate, err = sshkey.ParseStrictCertificate(fields[0]); err != nil {
			return nil, err
		}
		s.PublicKey = s.Certificate.Key
	} else if s.PublicKey, err = sshkey.ParsePublicKey(fields[0]); err != nil {
		return nil, err
	}
	return s, nil
}

func dearmor(data []byte) ([]byte, error) {
	text := strings.TrimRight(string(data), " \t\r\n")
	body, ok := strings.CutPrefix(text, beginLine)
	if !ok {
		return nil, malformed("armor: no begin line")
	}
	if body, ok = strings.CutSuffix(body, "\n"+endLine); !ok {
		return nil, malformed("armor: no end line")
	}
	body, ok = strings.CutPrefix(strings.TrimPrefix(body, "\r"), "\n")
	if !ok {
		return nil, malformed("armor")
	}
	out, err := base64.StdEncoding.Strict().DecodeString(body)
	if err != nil {
		return nil, malformed("armor: base64")
	}
	return out, nil
}

// PublicKeyBlob returns the public key field as it stands in the signature: the
// certificate if there is one.
func (s *Signature) PublicKeyBlob() []byte {
	if s.Certificate != nil {
		return s.Certificate.Blob
	}
	return s.PublicKey.Blob
}

// signedData is what the signature is made over (PROTOCOL.sshsig 3).
func signedData(message io.Reader, namespace string, reserved []byte, hashName string) ([]byte, error) {
	h, ok := newHash(hashName)
	if !ok {
		return nil, unsupported("hash algorithm")
	}
	w := h.New()
	if _, err := io.Copy(w, message); err != nil {
		return nil, err
	}
	out := []byte(magic)
	out = sshkey.AppendString(out, namespace)
	out = sshkey.AppendString(out, reserved)
	out = sshkey.AppendString(out, hashName)
	return sshkey.AppendString(out, w.Sum(nil)), nil
}

func digest(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA256:
		d := sha256.Sum256(data)
		return d[:]
	case crypto.SHA384:
		d := sha512.Sum384(data)
		return d[:]
	default:
		d := sha512.Sum512(data)
		return d[:]
	}
}

// curveHash is the hash RFC 5656 section 6.2.1 gives a curve.
func curveHash(bits int) crypto.Hash {
	switch {
	case bits <= 256:
		return crypto.SHA256
	case bits <= 384:
		return crypto.SHA384
	}
	return crypto.SHA512
}

// VerifySignatureOnly verifies that the signature was made over message, for namespace, by
// the key it names. It does not say whether that key, or the certificate, is
// one to trust: Verify does. A nil policy means policy.Standard.
//
// A wrong namespace gives an error matching onecrypto.ErrPolicy before the
// message is read.
func (s *Signature) VerifySignatureOnly(message io.Reader, namespace string, p *policy.Policy) error {
	_, err := s.check(message, namespace, p, time.Now())
	return err
}

// VerifySignatureDetails is [Signature.VerifySignatureOnly] that also says what
// verified: for a security key, whether it was touched.
func (s *Signature) VerifySignatureDetails(message io.Reader, namespace string, p *policy.Policy) (*sshkey.SignatureResult, error) {
	return s.check(message, namespace, p, time.Now())
}

// algorithms are those an SSH signature may use: PROTOCOL.sshsig 3 rules out
// "ssh-rsa", and DSA keys are not read here.
var algorithms = sshkey.SignatureAlgorithms()

func (s *Signature) check(message io.Reader, namespace string, p *policy.Policy, at time.Time) (*sshkey.SignatureResult, error) {
	if s.PublicKey == nil {
		return nil, errSignature
	}
	if namespace == "" || s.Namespace != namespace {
		return nil, errNamespace
	}
	if p == nil {
		p = stdpolicy.Get()
	}
	if err := p.CheckKey(s.PublicKey.Key(), policy.UseVerify, at).Err(); err != nil {
		return nil, err
	}
	if s.Algorithm == sshkey.KeyTypeRSA {
		return nil, unsupported("RSA signature with SHA-1")
	}
	data, err := signedData(message, s.Namespace, s.Reserved, s.HashAlgorithm)
	if err != nil {
		return nil, err
	}
	result, err := s.PublicKey.VerifySignature(data, s.Blob, algorithms, p, at)
	if errors.Is(err, errs.ErrFormat) || errors.Is(err, errs.ErrTampered) || errors.Is(err, errs.ErrUnsupported) {
		return nil, errSignature
	}
	return result, err
}

type ecdsaSignature struct{ R, S *big.Int }

// SignOptions controls signing. A nil *SignOptions is the zero value.
type SignOptions struct {
	// Hash of the message: crypto.SHA512, the default, or crypto.SHA256. It
	// does not choose the hash of an RSA signature, which is always SHA-512.
	Hash crypto.Hash
	// Certificate, when set, is carried in the signature in place of the public
	// key. It must certify the signer's key.
	Certificate *sshkey.Certificate
	// Policy judges the key. Nil means policy.Standard.
	Policy *policy.Policy
}

// Sign signs message for namespace with an Ed25519, ECDSA or RSA key, in memory
// or behind any crypto.Signer, and returns the armored signature. A signer with
// a SignMessage method, as an RSA or ECDSA key in an ssh-agent has, is given
// the message. The signature is verified before it is returned.
func Sign(message io.Reader, signer crypto.Signer, namespace string, opts *SignOptions) ([]byte, error) {
	if opts == nil {
		opts = &SignOptions{}
	}
	if namespace == "" {
		return nil, malformed("namespace: empty")
	}
	if signer == nil {
		return nil, errs.New(errs.ErrWrongKey, "sshsig: no signer")
	}
	hashName := "sha512"
	switch opts.Hash {
	case 0, crypto.SHA512:
	case crypto.SHA256:
		hashName = "sha256"
	default:
		return nil, unsupported("hash algorithm")
	}
	public := signer.Public()
	pub, err := sshkey.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	p := opts.Policy
	if p == nil {
		p = stdpolicy.Get()
	}
	if err := p.CheckKey(public, policy.UseSign, time.Now()).Err(); err != nil {
		return nil, err
	}
	keyBlob := pub.Blob
	if c := opts.Certificate; c != nil {
		if !bytes.Equal(c.Key.Blob, pub.Blob) {
			return nil, errs.New(errs.ErrWrongKey, "sshsig: the certificate is for another key")
		}
		keyBlob = c.Blob
	}
	data, err := signedData(message, namespace, nil, hashName)
	if err != nil {
		return nil, err
	}
	algorithm := pub.Type
	var signOpts crypto.SignerOpts = crypto.Hash(0)
	input := data
	switch k := public.(type) {
	case ed25519.PublicKey:
	case *rsa.PublicKey:
		algorithm = rsaSHA512
		signOpts, input = crypto.SHA512, digest(crypto.SHA512, data)
	case *ecdsa.PublicKey:
		h := curveHash(k.Curve.Params().BitSize)
		signOpts, input = h, digest(h, data)
	default:
		return nil, unsupported("key type")
	}
	value, err := msgsign.Sign(signer, rand.Reader, data, input, signOpts)
	if err != nil {
		return nil, err
	}
	// A faulty or hostile token or agent must not pass off anything else.
	if !sigcheck.Verify(public, input, value, signOpts) {
		return nil, errs.New(errs.ErrTampered, "sshsig: the signature from the signer does not verify")
	}
	if _, ok := public.(*ecdsa.PublicKey); ok {
		var sig ecdsaSignature
		if rest, e := asn1.Unmarshal(value, &sig); e != nil || len(rest) != 0 || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
			return nil, malformed("ECDSA signature from the signer")
		}
		value = sshkey.AppendMpint(sshkey.AppendMpint(nil, sig.R.Bytes()), sig.S.Bytes())
	}
	blob := append([]byte(magic), 0, 0, 0, version)
	blob = sshkey.AppendString(blob, keyBlob)
	blob = sshkey.AppendString(blob, namespace)
	blob = sshkey.AppendString(blob, "")
	blob = sshkey.AppendString(blob, hashName)
	blob = sshkey.AppendString(blob, sshkey.AppendString(sshkey.AppendString(nil, algorithm), value))

	out := []byte(beginLine + "\n")
	for text := base64.StdEncoding.EncodeToString(blob); text != ""; {
		n := min(columns, len(text))
		out = append(append(out, text[:n]...), '\n')
		text = text[n:]
	}
	return append(out, endLine+"\n"...), nil
}

// VerifyOptions controls Verify. A nil *VerifyOptions is the zero value.
type VerifyOptions struct {
	// Time is when the signer must have been allowed, any certificate valid and
	// the algorithms acceptable to the policy. Zero means now. A signature
	// carries no time of its own.
	Time time.Time
	// Policy judges the keys. Nil means policy.Standard.
	Policy *policy.Policy
	// Revoked, when set, refuses a key or certificate that the list revokes,
	// with an error matching [sshkey.ErrRevoked].
	Revoked *sshkey.RevocationList
}

// Result describes a signature that verified.
type Result struct {
	Signature *Signature
	// Signer is the line of the allowed signers that accepted it.
	Signer *AllowedSigner
	// Details says what verified: for a security key, whether it was touched.
	Details *sshkey.SignatureResult
}

// Verify checks that signature is over message, for namespace, and that signers
// allow identity to have made it at the time.
//
// An altered message or signature gives an error matching onecrypto.ErrTampered.
// A key that signers do not know gives one matching onecrypto.ErrWrongKey. A key
// that they know but do not allow for this identity, namespace or time, and a
// wrong namespace, give one matching onecrypto.ErrPolicy.
func Verify(signature []byte, message io.Reader, namespace, identity string, signers *AllowedSigners, opts *VerifyOptions) (*Result, error) {
	if opts == nil {
		opts = &VerifyOptions{}
	}
	at := opts.Time
	if at.IsZero() {
		at = time.Now()
	}
	s, err := Parse(signature)
	if err != nil {
		return nil, err
	}
	details, err := s.check(message, namespace, opts.Policy, at)
	if err != nil {
		return nil, err
	}
	if signers == nil {
		return nil, errNotListed
	}
	signer, err := signers.allow(s, identity, namespace, at, opts.Policy)
	if err != nil {
		return nil, err
	}
	if opts.Revoked != nil {
		if s.Certificate != nil {
			err = opts.Revoked.CheckCertificate(s.Certificate)
		} else {
			err = opts.Revoked.Check(s.PublicKey)
		}
		if err != nil {
			return nil, err
		}
	}
	return &Result{Signature: s, Signer: signer, Details: details}, nil
}
