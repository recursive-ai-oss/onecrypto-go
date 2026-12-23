// Package sshkey reads and writes OpenSSH keys and certificates: public keys
// as wire blobs (RFC 4253 6.6), authorized_keys lines and RFC 4716 files,
// private keys in the openssh-key-v1 form (OpenSSH PROTOCOL.key), and
// certificates (PROTOCOL.certkeys).
//
// RSA, ECDSA on P-256, P-384 and P-521, and Ed25519 keys are read and
// written; FIDO security keys (PROTOCOL.u2f) are read. The legacy DSA keys are
// read only by the functions named for them.
//
// The package also checks signatures in the SSH wire form
// ([PublicKey.VerifySignature]), issues certificates ([IssueCertificate]),
// decides whether one may be used ([Certificate.Check]) and
// reads, writes and checks key revocation lists ([RevocationList]).
package sshkey

import (
	"bytes"
	"crypto"
	//lint:ignore SA1019 legacy DSA keys are read, never made
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The key types.
const (
	KeyTypeRSA       = "ssh-rsa"
	KeyTypeED25519   = "ssh-ed25519"
	KeyTypeECDSAP256 = "ecdsa-sha2-nistp256"
	KeyTypeECDSAP384 = "ecdsa-sha2-nistp384"
	KeyTypeECDSAP521 = "ecdsa-sha2-nistp521"
	KeyTypeSKED25519 = "sk-ssh-ed25519@openssh.com"
	KeyTypeSKECDSA   = "sk-ecdsa-sha2-nistp256@openssh.com"
)

// Limits on input.
const (
	maxBlobSize = 64 << 10
	maxLineSize = 128 << 10
	maxRSABits  = 16384
)

func malformed(what string) error { return errs.New(errs.ErrFormat, "sshkey: malformed "+what) }

func unsupported(what string) error {
	return errs.New(errs.ErrUnsupported, "sshkey: unsupported "+what)
}

// PublicKey is an SSH public key.
type PublicKey struct {
	// Type is the key type name.
	Type string
	// Blob is the wire encoding.
	Blob []byte
	// Comment and Options come from the line or file the key was read from.
	// Options is the options field of an authorized_keys line as written.
	Comment string
	Options string

	key         crypto.PublicKey
	application string
}

// Key returns the key as *rsa.PublicKey, *ecdsa.PublicKey,
// ed25519.PublicKey or, from the functions that read DSA, *dsa.PublicKey. For a security key it is the key inside, which signs
// only in the security key's own format.
func (k *PublicKey) Key() crypto.PublicKey { return k.key }

// Equal reports whether x is a *PublicKey with the same wire encoding, so of
// the same type and, for a security key, the same application. Comments and
// options are not compared.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKey)
	return ok && k != nil && o != nil && len(k.Blob) != 0 && bytes.Equal(k.Blob, o.Blob)
}

// Application returns the application string of a security key, and is empty
// for other keys.
func (k *PublicKey) Application() string { return k.application }

// Bits returns the size of the key: of the modulus or of the curve.
func (k *PublicKey) Bits() int {
	switch p := k.key.(type) {
	case *rsa.PublicKey:
		return p.N.BitLen()
	case *ecdsa.PublicKey:
		return p.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	case *dsa.PublicKey:
		return p.P.BitLen()
	}
	return 0
}

// Fingerprint returns the SHA-256 fingerprint in the form ssh-keygen prints.
func (k *PublicKey) Fingerprint() string {
	s := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

func ecdsaCurve(name string) (ecdh.Curve, elliptic.Curve) {
	switch name {
	case "nistp256":
		return ecdh.P256(), elliptic.P256()
	case "nistp384":
		return ecdh.P384(), elliptic.P384()
	case "nistp521":
		return ecdh.P521(), elliptic.P521()
	}
	return nil, nil
}

// ecdsaPublic checks that point is an uncompressed point on the curve
// (SEC 1 3.2.2).
func ecdsaPublic(name string, point []byte) (*ecdsa.PublicKey, error) {
	c, _ := ecdsaCurve(name)
	if c == nil {
		return nil, unsupported("curve")
	}
	p, err := c.NewPublicKey(point)
	if err != nil {
		return nil, malformed("ECDSA public key: not a point of the curve")
	}
	// crypto/x509 builds the standard type without arithmetic of our own.
	spki, err := x509.MarshalPKIXPublicKey(p)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "sshkey: ECDSA public key", err)
	}
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "sshkey: ECDSA public key", err)
	}
	return k.(*ecdsa.PublicKey), nil
}

func rsaPublic(e, n []byte) (*rsa.PublicKey, error) {
	if len(n) == 0 || len(n) > maxRSABits/8 || len(e) == 0 || len(e) > 4 {
		return nil, malformed("RSA public key")
	}
	var exp uint64
	for _, b := range e {
		exp = exp<<8 | uint64(b)
	}
	if exp < 3 || exp&1 == 0 || exp > 1<<31-1 || n[len(n)-1]&1 == 0 {
		return nil, malformed("RSA public key")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp)}, nil
}

// publicFields reads the fields that follow the type name. typ is the plain
// key type, also for a certificate.
func publicFields(r *Reader, typ string) (key crypto.PublicKey, application string, err error) {
	switch typ {
	case KeyTypeRSA:
		e, err := r.Mpint()
		if err != nil {
			return nil, "", err
		}
		n, err := r.Mpint()
		if err != nil {
			return nil, "", err
		}
		k, err := rsaPublic(e, n)
		if err != nil {
			return nil, "", err
		}
		return k, "", nil
	case KeyTypeED25519, KeyTypeSKED25519:
		p, err := r.Bytes()
		if err != nil {
			return nil, "", err
		}
		if len(p) != ed25519.PublicKeySize {
			return nil, "", malformed("Ed25519 public key")
		}
		key = ed25519.PublicKey(bytes.Clone(p))
	case KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeECDSAP521, KeyTypeSKECDSA:
		curve, err := r.text()
		if err != nil {
			return nil, "", err
		}
		want := "nistp256"
		if typ != KeyTypeSKECDSA {
			want = strings.TrimPrefix(typ, "ecdsa-sha2-")
		}
		if curve != want {
			return nil, "", malformed("ECDSA public key: curve does not match the type")
		}
		point, err := r.Bytes()
		if err != nil {
			return nil, "", err
		}
		k, err := ecdsaPublic(curve, point)
		if err != nil {
			return nil, "", err
		}
		key = k
	default:
		return nil, "", unsupported("key type")
	}
	if typ == KeyTypeSKED25519 || typ == KeyTypeSKECDSA {
		if application, err = r.text(); err != nil {
			return nil, "", err
		}
	}
	return key, application, nil
}

// ParsePublicKey reads the wire encoding of a public key. A certificate is
// read by [ParseCertificate].
func ParsePublicKey(blob []byte) (*PublicKey, error) {
	if len(blob) > maxBlobSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: public key too large")
	}
	blob = bytes.Clone(blob)
	r := NewReader(blob)
	typ, err := r.text()
	if err != nil {
		return nil, err
	}
	key, app, err := publicFields(r, typ)
	if err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, malformed("public key: trailing data")
	}
	return &PublicKey{Type: typ, Blob: blob, key: key, application: app}, nil
}

// NewPublicKey returns the SSH form of an *rsa.PublicKey, *ecdsa.PublicKey or
// ed25519.PublicKey.
func NewPublicKey(pub crypto.PublicKey) (*PublicKey, error) {
	var blob []byte
	switch p := pub.(type) {
	case *rsa.PublicKey:
		if p == nil || p.N == nil || p.E < 0 {
			return nil, malformed("RSA public key")
		}
		blob = AppendString(nil, KeyTypeRSA)
		blob = AppendMpint(blob, big.NewInt(int64(p.E)).Bytes())
		blob = AppendMpint(blob, p.N.Bytes())
	case *ecdsa.PublicKey:
		e, err := p.ECDH()
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "sshkey: ECDSA public key", err)
		}
		var name string
		switch p.Curve {
		case elliptic.P256():
			name = "nistp256"
		case elliptic.P384():
			name = "nistp384"
		case elliptic.P521():
			name = "nistp521"
		default:
			return nil, unsupported("curve")
		}
		blob = AppendString(nil, "ecdsa-sha2-"+name)
		blob = AppendString(blob, name)
		blob = AppendString(blob, e.Bytes())
	case ed25519.PublicKey:
		if len(p) != ed25519.PublicKeySize {
			return nil, malformed("Ed25519 public key")
		}
		blob = AppendString(nil, KeyTypeED25519)
		blob = AppendString(blob, []byte(p))
	default:
		return nil, unsupported("public key type")
	}
	return ParsePublicKey(blob)
}

// splitLine splits an authorized_keys line into its options, key type,
// decoded blob and comment (sshd(8), AUTHORIZED_KEYS FILE FORMAT).
func splitLine(line []byte) (options, typ string, blob []byte, comment string, err error) {
	bad := func() (string, string, []byte, string, error) {
		return "", "", nil, "", malformed("key line")
	}
	if len(line) > maxLineSize {
		return "", "", nil, "", errs.New(errs.ErrLimit, "sshkey: line too long")
	}
	s := strings.Trim(string(line), " \t\r\n")
	if s == "" || s[0] == '#' || strings.ContainsAny(s, "\r\n") {
		return bad()
	}
	isType := func(s string) bool {
		return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-sha2-") || strings.HasPrefix(s, "sk-")
	}
	if !isType(s) {
		quoted, i := false, 0
		for ; i < len(s); i++ {
			c := s[i]
			if quoted && c == '\\' && i+1 < len(s) && s[i+1] == '"' {
				i++
			} else if c == '"' {
				quoted = !quoted
			} else if !quoted && (c == ' ' || c == '\t') {
				break
			}
		}
		if quoted || i >= len(s) {
			return bad()
		}
		options, s = s[:i], strings.TrimLeft(s[i:], " \t")
	}
	cut := func() string {
		i := strings.IndexAny(s, " \t")
		if i < 0 {
			i = len(s)
		}
		f := s[:i]
		s = strings.TrimLeft(s[i:], " \t")
		return f
	}
	typ = cut()
	b64 := cut()
	if !isType(typ) || b64 == "" {
		return bad()
	}
	blob, err = base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return bad()
	}
	// The blob names its type too, and the two have to agree.
	if name, err := NewReader(blob).text(); err != nil || name != typ {
		return bad()
	}
	return options, typ, blob, s, nil
}

// ParseAuthorizedKey reads one line of an authorized_keys or .pub file: the
// options if any, the key type, the key in base64 and the comment.
func ParseAuthorizedKey(line []byte) (*PublicKey, error) {
	options, _, blob, comment, err := splitLine(line)
	if err != nil {
		return nil, err
	}
	k, err := ParsePublicKey(blob)
	if err != nil {
		return nil, err
	}
	k.Options, k.Comment = options, comment
	return k, nil
}

// MarshalAuthorizedKey returns the line of the key, with its options and
// comment and a final newline. Line breaks in either are written as spaces.
func (k *PublicKey) MarshalAuthorizedKey() []byte {
	var b []byte
	if k.Options != "" {
		b = append(append(b, oneLine(k.Options)...), ' ')
	}
	b = append(append(b, k.Type...), ' ')
	b = base64.StdEncoding.AppendEncode(b, k.Blob)
	if k.Comment != "" {
		b = append(append(b, ' '), oneLine(k.Comment)...)
	}
	return append(b, '\n')
}

func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

const (
	rfc4716Begin = "---- BEGIN SSH2 PUBLIC KEY ----"
	rfc4716End   = "---- END SSH2 PUBLIC KEY ----"
)

// ParseRFC4716 reads a public key file in the format of RFC 4716. Of the
// headers, the comment is kept.
func ParseRFC4716(data []byte) (*PublicKey, error) {
	bad := malformed("RFC 4716 file")
	if len(data) > maxLineSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: public key file too large")
	}
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(string(data)), "\r", "\n"), "\n")
	lines = slices.DeleteFunc(lines, func(l string) bool { return l == "" })
	if len(lines) < 3 || lines[0] != rfc4716Begin || lines[len(lines)-1] != rfc4716End {
		return nil, bad
	}
	lines = lines[1 : len(lines)-1]
	comment := ""
	for len(lines) > 0 && strings.Contains(lines[0], ":") {
		var header strings.Builder
		for {
			l := lines[0]
			lines = lines[1:]
			// RFC 4716 3.3: a backslash continues the header.
			more := strings.HasSuffix(l, `\`)
			header.WriteString(strings.TrimSuffix(l, `\`))
			if !more {
				break
			}
			if len(lines) == 0 {
				return nil, bad
			}
		}
		tag, value, _ := strings.Cut(header.String(), ":")
		if strings.EqualFold(tag, "Comment") {
			comment = strings.TrimSpace(value)
			if len(comment) >= 2 && comment[0] == '"' && comment[len(comment)-1] == '"' {
				comment = comment[1 : len(comment)-1]
			}
		}
	}
	blob, err := base64.StdEncoding.DecodeString(strings.Join(lines, ""))
	if err != nil {
		return nil, bad
	}
	k, err := ParsePublicKey(blob)
	if err != nil {
		return nil, err
	}
	k.Comment = comment
	return k, nil
}

// MarshalRFC4716 returns the key as an RFC 4716 file.
func (k *PublicKey) MarshalRFC4716() []byte {
	b := []byte(rfc4716Begin + "\n")
	if k.Comment != "" {
		// RFC 4716 3.3: header lines are at most 72 bytes.
		h := `Comment: "` + oneLine(k.Comment) + `"`
		for len(h) > 72 {
			b = append(append(b, h[:71]...), '\\', '\n')
			h = h[71:]
		}
		b = append(append(b, h...), '\n')
	}
	e := base64.StdEncoding.EncodeToString(k.Blob)
	for len(e) > 70 {
		b = append(append(b, e[:70]...), '\n')
		e = e[70:]
	}
	return append(append(b, e...), "\n"+rfc4716End+"\n"...)
}
