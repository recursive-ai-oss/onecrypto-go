package onecrypto

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/keyapi"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/internal/spkid"
	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

// Limits of Load on what one file holds.
const (
	maxLoadItems = 4096
	// maxLoadEncrypted bounds the key derivations one file can ask for.
	maxLoadEncrypted = 16
)

// LoadOptions says how [Load] opens protected files. A nil pointer means no
// passphrase and the default limits.
type LoadOptions struct {
	// Passphrase opens encrypted items; nil means there is none.
	Passphrase []byte `json:"-"`
	// PassphraseFunc, when set, is used instead of Passphrase. It is called at
	// most once for each encrypted item that no earlier passphrase opens, with
	// a short description of it, and returns nil when it has none.
	PassphraseFunc func(item string) ([]byte, error)
	// Limits bounds parsing and key derivation. A protected item chooses its
	// own derivation cost, by default up to about 50 seconds and 2 GiB; lower
	// MaxPBKDF2Iterations, MaxScryptWork, MaxKDFMemory and MaxBcryptRounds for
	// files from others. The bounds hold for each item separately.
	Limits policy.Limits
}

// String does not show the passphrase, so that printing or logging does not leak it.
func (LoadOptions) String() string { return "onecrypto.LoadOptions" }

// GoString does the same for %#v.
func (v LoadOptions) GoString() string { return v.String() }

// PrivateKey is a private key found by [Load].
type PrivateKey struct {
	// Key is the key: a type of [pkcs8.PrivateKeyInfo.Key]. It is nil when
	// the key can be read but not used, such as a DSA key or a security key.
	Key crypto.PrivateKey
	// Info is the key as PKCS #8, nil for a security key.
	Info *pkcs8.PrivateKeyInfo
	// Comment comes from an OpenSSH key, FriendlyName and Certificate from a
	// PKCS #12 file.
	Comment      string
	FriendlyName string
	Certificate  *pkix.Certificate
	// SSHPublicKey is set for keys read from the OpenSSH form.
	SSHPublicKey *sshkey.PublicKey
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "onecrypto.PrivateKey" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// Public returns the public key, or nil when it is not known.
func (k *PrivateKey) Public() crypto.PublicKey {
	if p, ok := k.Key.(interface{ Public() crypto.PublicKey }); ok {
		return p.Public()
	}
	if k.SSHPublicKey != nil {
		return k.SSHPublicKey.Key()
	}
	return nil
}

// Signer returns the key as a crypto.Signer, if it can sign. A key that its
// file restricts to one scheme, such as RSASSA-PSS (see Info.Algorithm), is
// not restricted by the returned value.
func (k *PrivateKey) Signer() (crypto.Signer, bool) {
	s, ok := k.Key.(crypto.Signer)
	return s, ok
}

// Decrypter returns the key as a crypto.Decrypter, if it can decrypt.
func (k *PrivateKey) Decrypter() (crypto.Decrypter, bool) {
	d, ok := k.Key.(crypto.Decrypter)
	return d, ok
}

// KeyAgreer returns the key as a [KeyAgreer], if it can agree on a key.
func (k *PrivateKey) KeyAgreer() (KeyAgreer, bool) {
	if k.Key == nil {
		return nil, false
	}
	a, err := keyapi.Agreer(k.Key)
	if err != nil {
		return nil, false
	}
	return a, true
}

// Loaded is what a file holds, each list in the order of the file.
type Loaded struct {
	// Certificates, CRLs, CertificateRequests and OCSPResponses have been
	// parsed, not verified: no signature is checked. The Raw field of each
	// holds its octets.
	Certificates        []*pkix.Certificate
	CRLs                []*pkix.CRL
	CertificateRequests []*pkix.CertificateRequest
	OCSPResponses       []*pkix.OCSPResponse
	PublicKeys          []pkix.PublicKeyInfo
	PrivateKeys         []*PrivateKey
	SSHPublicKeys       []*sshkey.PublicKey
	SSHCertificates     []*sshkey.Certificate
	// Warnings says what was weak or legacy in the protection of anything that
	// was opened: the decisions of policy.Standard that are not Accepted, each
	// once. Loading enforces none of them, so one may be Rejected.
	Warnings []policy.Decision
}

func (l *Loaded) warn(list []policy.Decision) {
	for _, d := range list {
		if !slices.ContainsFunc(l.Warnings, func(w policy.Decision) bool {
			return w.Algorithm == d.Algorithm && w.Reason == d.Reason
		}) {
			l.Warnings = append(l.Warnings, d)
		}
	}
}

func (l *Loaded) count() int {
	return len(l.Certificates) + len(l.CRLs) + len(l.CertificateRequests) + len(l.OCSPResponses) +
		len(l.PublicKeys) + len(l.PrivateKeys) + len(l.SSHPublicKeys) + len(l.SSHCertificates)
}

// LoadError says why [Load] failed. It matches the error category of Err.
type LoadError struct {
	// Considered says what the data was taken to be and why other forms did
	// not apply.
	Considered []string
	Err        error
}

func (e *LoadError) Error() string {
	return "onecrypto: cannot load (" + strings.Join(e.Considered, "; ") + "): " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *LoadError) Unwrap() error { return e.Err }

// Load reads a key or certificate file of any kind, told apart by its content:
//
//   - DER or BER: certificates, CRLs, certificate requests, OCSP responses,
//     public keys, private keys (PKCS #8, encrypted or not, PKCS #1, SEC 1 and
//     DSA), PKCS #12 and certs-only CMS messages;
//   - PEM, any number of blocks of those and of OpenSSH private keys;
//   - OpenSSH private keys, public keys and certificates, as blobs, as
//     authorized_keys lines or as an RFC 4716 file.
//
// OpenPGP, age and other formats are not read here: ASCII-armored OpenPGP data
// is an error matching ErrUnsupported (see package openpgp). Loading verifies no
// signature and makes no trust decision. Nothing is returned unless the whole
// file loads. A PKCS #12 file without a passphrase is tried with the empty
// one, and one without a MAC is refused.
//
// Errors are a [*LoadError].
func Load(data []byte, opts *LoadOptions) (*Loaded, error) {
	l := &loader{out: &Loaded{}}
	if opts != nil {
		l.opts = *opts
	}
	l.limits = l.opts.Limits.WithDefaults()
	err := l.load(data)
	if err == nil && l.out.count() == 0 {
		err = errs.New(errs.ErrFormat, "onecrypto: the file holds no key or certificate")
	}
	if err != nil {
		return nil, &LoadError{Considered: l.considered, Err: err}
	}
	return l.out, nil
}

// LoadReader reads r to its end, up to the MaxContentSize limit, and loads
// what it read as [Load] does.
func LoadReader(r io.Reader, opts *LoadOptions) (*Loaded, error) {
	var limits policy.Limits
	if opts != nil {
		limits = opts.Limits
	}
	limit := limits.WithDefaults().MaxContentSize
	data, err := io.ReadAll(io.LimitReader(r, min(limit, 1<<62)+1))
	if err != nil {
		return nil, err
	}
	return Load(data, opts)
}

type loader struct {
	opts       LoadOptions
	limits     policy.Limits
	out        *Loaded
	considered []string
	// passphrases that have opened an item.
	passphrases [][]byte
	encrypted   int
}

func (l *loader) consider(s string) { l.considered = append(l.considered, s) }

func unrecognized(what string) error {
	return errs.New(errs.ErrFormat, "onecrypto: unrecognized "+what)
}

func (l *loader) load(data []byte) error {
	if int64(len(data)) > l.limits.MaxContentSize {
		l.consider("any form: not looked at")
		return errs.New(errs.ErrLimit, "onecrypto: file too large")
	}
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	switch {
	case len(bytes.TrimSpace(data)) == 0:
		l.consider("any form: the data is empty")
		return errs.New(errs.ErrFormat, "onecrypto: empty file")
	case data[0] == 0x30:
		l.consider("DER or BER: the first byte is that of a SEQUENCE")
		_, rest, err := l.der().Parse(data)
		if err != nil {
			return errs.Wrap(errs.ErrFormat, "onecrypto: malformed DER", err)
		}
		if len(bytes.TrimLeft(rest, " \t\r\n\x00")) != 0 {
			return errs.New(errs.ErrFormat, "onecrypto: data after the encoded structure")
		}
		return l.asn1(data[:len(data)-len(rest)])
	}
	l.consider("DER or BER: the first byte is not that of a SEQUENCE")
	if bytes.HasPrefix(data, []byte("openssh-key-v1\x00")) {
		l.consider("OpenSSH private key")
		return l.sshPrivate(data, "OpenSSH private key")
	}
	l.consider("OpenSSH private key: no openssh-key-v1 header")
	if typ := blobType(data); typ != "" {
		l.consider("SSH wire blob")
		if strings.Contains(typ, "-cert-v01@openssh.com") {
			c, err := sshkey.ParseCertificate(data)
			if err != nil {
				return err
			}
			l.out.SSHCertificates = append(l.out.SSHCertificates, c)
			return nil
		}
		k, err := sshkey.ParsePublicKey(data)
		if err != nil {
			return err
		}
		l.out.SSHPublicKeys = append(l.out.SSHPublicKeys, k)
		return nil
	}
	l.consider("SSH wire blob: no key type name")
	text := pemutil.Text(data)
	if err := openPGP(text); err != nil {
		return err
	}
	block, rest, err := pemutil.Next(text)
	if block != nil || err != nil {
		l.consider("PEM")
		return l.pem(block, rest, err)
	}
	l.consider("PEM: no BEGIN line")
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("---- BEGIN SSH2 PUBLIC KEY ----")) {
		l.consider("RFC 4716")
		k, err := sshkey.ParseRFC4716(data)
		if err != nil {
			return err
		}
		l.out.SSHPublicKeys = append(l.out.SSHPublicKeys, k)
		return nil
	}
	l.consider("RFC 4716: no BEGIN SSH2 line")
	l.consider("authorized_keys lines")
	return l.lines(data)
}

// blobType returns the key type name at the start of an SSH wire blob.
func blobType(data []byte) string {
	if len(data) < 8 {
		return ""
	}
	n := binary.BigEndian.Uint32(data)
	if n > 64 || uint64(n) > uint64(len(data)-4) {
		return ""
	}
	name := string(data[4 : 4+n])
	for _, p := range []string{"ssh-", "ecdsa-sha2-", "sk-"} {
		if strings.HasPrefix(name, p) {
			return name
		}
	}
	return ""
}

func (l *loader) lines(data []byte) error {
	first := true
	n := 0
	for line := range bytes.Lines(data) {
		n++
		s := bytes.TrimSpace(line)
		if len(s) == 0 || s[0] == '#' {
			continue
		}
		if l.out.count() >= maxLoadItems {
			return errs.New(errs.ErrLimit, "onecrypto: too many items in the file")
		}
		var err error
		if bytes.Contains(s, []byte("-cert-v01@openssh.com ")) {
			var c *sshkey.Certificate
			if c, err = sshkey.ParseAuthorizedCertificate(s); err == nil {
				l.out.SSHCertificates = append(l.out.SSHCertificates, c)
			}
		} else {
			var k *sshkey.PublicKey
			if k, err = sshkey.ParseAuthorizedKey(s); err == nil {
				l.out.SSHPublicKeys = append(l.out.SSHPublicKeys, k)
			}
		}
		if err != nil {
			if first {
				return unrecognized("content")
			}
			return errs.Wrap(errs.ErrFormat, "onecrypto: line "+strconv.Itoa(n), err)
		}
		first = false
	}
	return nil
}

// openPGP refuses data whose next BEGIN line is ASCII armor (RFC 9580 6.2),
// which looks like PEM and is not.
func openPGP(data []byte) error {
	i := bytes.Index(data, []byte("-----BEGIN "))
	if i < 0 || !bytes.HasPrefix(data[i:], []byte("-----BEGIN PGP ")) {
		return nil
	}
	return errs.New(errs.ErrUnsupported, "onecrypto: OpenPGP data is not loaded; use package openpgp")
}

func (l *loader) pem(block *pem.Block, rest []byte, err error) error {
	for n := 1; ; n++ {
		if err != nil {
			return err
		}
		if block == nil {
			return nil
		}
		if n > maxLoadItems || l.out.count() >= maxLoadItems {
			return errs.New(errs.ErrLimit, "onecrypto: too many items in the file")
		}
		if err := l.block(block, n); err != nil {
			return err
		}
		if err := openPGP(rest); err != nil {
			return err
		}
		block, rest, err = pemutil.Next(rest)
	}
}

func (l *loader) block(b *pem.Block, n int) error {
	item := "PEM block " + strconv.Itoa(n) + " (" + b.Type + ")"
	switch b.Type {
	case "CERTIFICATE", "X509 CERTIFICATE":
		return l.certificate(b.Bytes)
	case "TRUSTED CERTIFICATE":
		// OpenSSL's trust settings follow the certificate and are not read.
		e, _, err := l.der().Parse(b.Bytes)
		if err != nil {
			return errs.Wrap(errs.ErrFormat, "onecrypto: "+item, err)
		}
		return l.certificate(e.Raw)
	case "X509 CRL":
		return l.expect(b.Bytes, kindCRL, l.crl)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		return l.expect(b.Bytes, kindCSR, l.request)
	case "OCSP RESPONSE":
		return l.expect(b.Bytes, kindOCSP, l.ocspResponse)
	case "PUBLIC KEY":
		return l.publicKey(b.Bytes)
	case "RSA PUBLIC KEY":
		return l.rsaPublicKey(b.Bytes)
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY":
		if _, encrypted := b.Headers["DEK-Info"]; !encrypted {
			info, err := pkcs8.ParseBlock(b, nil, l.limits)
			if err != nil {
				return err
			}
			return l.privateKey(info)
		}
		var info *pkcs8.PrivateKeyInfo
		if err := l.open(item, func(pass []byte) (err error) {
			info, err = pkcs8.ParseBlock(b, pass, l.limits)
			return err
		}); err != nil {
			return err
		}
		return l.privateKey(info)
	case "ENCRYPTED PRIVATE KEY":
		return l.encryptedKey(b.Bytes, item)
	case "OPENSSH PRIVATE KEY":
		return l.sshPrivate(b.Bytes, item)
	case "PKCS7", "CMS":
		return l.contentInfo(b.Bytes)
	case "EC PARAMETERS", "DH PARAMETERS", "DSA PARAMETERS", "X9.42 DH PARAMETERS", "PARAMETERS":
		return nil
	case "ATTRIBUTE CERTIFICATE":
		return errs.New(errs.ErrUnsupported, "onecrypto: attribute certificates are not loaded")
	}
	return errs.New(errs.ErrUnsupported, "onecrypto: unrecognized PEM label "+strconv.Quote(b.Type))
}

// open calls try with passphrases until one opens the item: those that opened
// earlier items first, then the caller's.
func (l *loader) open(item string, try func([]byte) error) error {
	if l.encrypted++; l.encrypted > maxLoadEncrypted {
		return errs.New(errs.ErrLimit, "onecrypto: too many encrypted items in the file")
	}
	for _, p := range l.passphrases {
		if err := try(p); err != pbe.ErrDecrypt {
			return err
		}
	}
	pass := l.opts.Passphrase
	if l.opts.PassphraseFunc != nil {
		var err error
		if pass, err = l.opts.PassphraseFunc(item); err != nil {
			return err
		}
	}
	if err := try(pass); err != nil {
		return err
	}
	l.passphrases = append(l.passphrases, pass)
	return nil
}

func (l *loader) encryptedKey(data []byte, item string) error {
	alg, ct, err := pbe.EncryptedKey(data, l.limits)
	if err != nil {
		return err
	}
	var info *pkcs8.PrivateKeyInfo
	var warnings []policy.Decision
	err = l.open(item, func(pass []byte) error {
		if pass == nil {
			return errs.New(errs.ErrPassphrase, "onecrypto: a passphrase is needed")
		}
		meter := pbe.NewMeter(l.limits)
		out, err := pbe.Decrypt(meter, alg, ct, pbe.Password{UTF8: pass}, func(p []byte) bool {
			var err error
			info, err = pkcs8.Parse(p, l.limits)
			return err == nil
		})
		clear(out)
		warnings = meter.Warnings
		return err
	})
	if err != nil {
		return err
	}
	info.Warnings = warnings
	return l.privateKey(info)
}

func (l *loader) sshPrivate(data []byte, item string) error {
	header, err := sshkey.Inspect(data)
	if err != nil {
		return err
	}
	var k *sshkey.PrivateKey
	try := func(pass []byte) (err error) {
		k, err = sshkey.ParsePrivateKey(data, pass, l.limits)
		return err
	}
	if header.Cipher == "none" {
		err = try(nil)
	} else {
		err = l.open(item+" "+header.PublicKey.Type+" "+header.PublicKey.Fingerprint(), try)
	}
	if err != nil {
		return err
	}
	out := &PrivateKey{Key: k.Key, Comment: k.Comment, SSHPublicKey: k.PublicKey}
	if k.Key != nil {
		if out.Info, err = pkcs8.New(k.Key, false); err != nil {
			return err
		}
	}
	l.out.PrivateKeys = append(l.out.PrivateKeys, out)
	l.out.warn(k.Warnings)
	return nil
}

func (l *loader) certificate(data []byte) error {
	c, err := pkix.ParseCertificate(data, nil)
	if err != nil {
		return err
	}
	l.out.Certificates = append(l.out.Certificates, c)
	return nil
}

func (l *loader) publicKey(data []byte) error {
	p, err := pkix.ParsePublicKeyInfo(data)
	if err != nil {
		return err
	}
	l.out.PublicKeys = append(l.out.PublicKeys, p)
	return nil
}

func (l *loader) rsaPublicKey(data []byte) error {
	k, err := x509.ParsePKCS1PublicKey(data)
	if err != nil {
		return errs.Wrap(errs.ErrFormat, "onecrypto: malformed RSA public key", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return errs.Wrap(errs.ErrFormat, "onecrypto: malformed RSA public key", err)
	}
	return l.publicKey(spki)
}

// privateKey adds a key read as PKCS #8. A key that cannot be used is kept
// with no Key; one that is malformed fails.
func (l *loader) privateKey(info *pkcs8.PrivateKeyInfo) error {
	l.out.warn(info.Warnings)
	k := &PrivateKey{Info: info}
	key, err := info.Key()
	switch {
	case err == nil:
		k.Key = key
	case !errors.Is(err, ErrUnsupported):
		return err
	}
	l.out.PrivateKeys = append(l.out.PrivateKeys, k)
	return nil
}

func (l *loader) pkcs12(data []byte) error {
	options := &pkcs12.ParseOptions{Limits: l.limits}
	var f *pkcs12.File
	try := func(pass []byte) (err error) {
		f, err = pkcs12.Parse(data, pass, options)
		return err
	}
	if err := l.open("PKCS #12 file", try); err != nil {
		return err
	}
	l.out.warn(f.Warnings)
	certs := map[*pkcs12.Certificate]*pkix.Certificate{}
	if len(f.Certificates)+len(f.CRLs)+len(f.Keys) > maxLoadItems {
		return errs.New(errs.ErrLimit, "onecrypto: too many items in the file")
	}
	for _, c := range f.Certificates {
		if err := l.certificate(c.Raw); err != nil {
			return err
		}
		certs[c] = l.out.Certificates[len(l.out.Certificates)-1]
	}
	for _, c := range f.CRLs {
		if err := l.crl(c.Raw); err != nil {
			return err
		}
	}
	// Certificates are looked up in tables, so that a file of many keys and
	// certificates costs no more than their sum. As in
	// pkcs12.File.CertificateFor, the public key decides and the local key
	// identifier chooses among matches.
	type pair struct{ key, id string }
	byID, byPair, byKey := map[string]*pkix.Certificate{}, map[pair]*pkix.Certificate{}, map[string]*pkix.Certificate{}
	for _, c := range f.Certificates {
		p, id := certs[c], string(c.LocalKeyID)
		key := spkid.Of(p.PublicKey)
		if _, ok := byKey[key]; !ok {
			byKey[key] = p
		}
		if id == "" {
			continue
		}
		if _, ok := byID[id]; !ok {
			byID[id] = p
		}
		if _, ok := byPair[pair{key, id}]; !ok {
			byPair[pair{key, id}] = p
		}
	}
	for _, key := range f.Keys {
		if err := l.privateKey(key.Info); err != nil {
			return err
		}
		k := l.out.PrivateKeys[len(l.out.PrivateKeys)-1]
		k.FriendlyName = key.FriendlyName
		var public pkix.PublicKeyInfo
		spki, err := key.Info.MarshalPublicKey()
		if err == nil {
			public, err = pkix.ParsePublicKeyInfo(spki)
		}
		if err != nil {
			// Only the identifier can pair a key whose public key is unknown.
			k.Certificate = byID[string(key.LocalKeyID)]
			continue
		}
		id := spkid.Of(public)
		if k.Certificate = byPair[pair{id, string(key.LocalKeyID)}]; k.Certificate == nil {
			k.Certificate = byKey[id]
		}
	}
	return nil
}

// contentInfo takes the certificates of a certs-only SignedData.
func (l *loader) contentInfo(data []byte) error {
	sd, err := cms.ParseSignedData(data, l.limits)
	if err != nil {
		return errs.Wrap(errs.ErrUnsupported, "onecrypto: only a certs-only CMS message is loaded", err)
	}
	if len(sd.Signers) != 0 || sd.Content != nil {
		return errs.New(errs.ErrUnsupported, "onecrypto: a signed message is not loaded; use package cms")
	}
	l.out.Certificates = append(l.out.Certificates, sd.Certificates...)
	for _, c := range sd.CRLs {
		if err := l.crl(c); err != nil {
			return err
		}
	}
	return nil
}

func (l *loader) der() der.Options {
	return der.Options{MaxDepth: l.limits.MaxDepth, MaxElements: l.limits.MaxElements}
}

type kind int

const (
	kindUnknown kind = iota
	kindCertificate
	kindCRL
	kindCSR
	kindAttributeCertificate
	kindOCSP
	kindPKCS12
	kindPKCS8
	kindSEC1
	kindRSAPublic
	kindRSAPrivate
	kindDSAPrivate
	kindPublicKey
	kindEncryptedKey
	kindContentInfo
)

// outline tells what an encoded structure is from its first elements.
func (l *loader) outline(data []byte) kind {
	e, err := l.der().Decode(data)
	if err != nil || !e.IsUniversal(der.TagSequence) {
		return kindUnknown
	}
	c, err := e.Children()
	if err != nil || len(c) < 2 {
		if err == nil && len(c) == 1 && c[0].IsUniversal(der.TagEnumerated) {
			return kindOCSP
		}
		return kindUnknown
	}
	seq := func(e der.Element) []der.Element {
		if !e.IsUniversal(der.TagSequence) {
			return nil
		}
		f, err := e.Children()
		if err != nil {
			return nil
		}
		return f
	}
	switch c0, c1 := c[0], c[1]; {
	case c0.IsUniversal(der.TagSequence) && len(c) == 3 && c[2].IsUniversal(der.TagBitString) && c1.IsUniversal(der.TagSequence):
		// A signed structure (RFC 5280 4.1.1, 5.1.1).
		t := seq(c0)
		switch {
		case len(t) < 2:
		case t[0].IsContext(0):
			return kindCertificate
		case t[0].IsUniversal(der.TagSequence):
			return kindCRL
		case t[0].IsUniversal(der.TagInteger) && t[1].IsUniversal(der.TagSequence):
			f := seq(t[1])
			switch {
			case len(f) == 0 || f[0].IsUniversal(der.TagSet):
				return kindCSR
			case f[0].Class == der.ClassContext:
				return kindAttributeCertificate
			case f[0].IsUniversal(der.TagOID) && len(t) > 3:
				if t[3].IsUniversal(der.TagSequence) {
					return kindCertificate
				}
				return kindCRL
			}
		}
	case c0.IsUniversal(der.TagEnumerated):
		if len(c) == 2 {
			return kindOCSP
		}
	case c0.IsUniversal(der.TagInteger):
		f := seq(c1)
		switch {
		case len(f) == 2 && f[1].IsContext(0):
			return kindPKCS12
		case c1.IsUniversal(der.TagSequence) && len(c) > 2 && c[2].IsUniversal(der.TagOctetString):
			return kindPKCS8
		case c1.IsUniversal(der.TagOctetString):
			return kindSEC1
		case c1.IsUniversal(der.TagInteger) && len(c) == 2:
			return kindRSAPublic
		case c1.IsUniversal(der.TagInteger) && len(c) >= 9:
			return kindRSAPrivate
		case c1.IsUniversal(der.TagInteger) && len(c) == 6:
			return kindDSAPrivate
		}
	case c0.IsUniversal(der.TagSequence) && len(c) == 2 && c1.IsUniversal(der.TagBitString):
		return kindPublicKey
	case c0.IsUniversal(der.TagSequence) && len(c) == 2 && c1.IsUniversal(der.TagOctetString):
		return kindEncryptedKey
	case c0.IsUniversal(der.TagOID) && c1.IsContext(0):
		return kindContentInfo
	}
	return kindUnknown
}

func (l *loader) expect(data []byte, want kind, load func([]byte) error) error {
	if l.outline(data) != want {
		return errs.New(errs.ErrFormat, "onecrypto: the block does not hold what its label says")
	}
	return load(data)
}

func (l *loader) crl(data []byte) error {
	c, err := pkix.ParseCRL(data, nil)
	if err != nil {
		return err
	}
	l.out.CRLs = append(l.out.CRLs, c)
	return nil
}

func (l *loader) request(data []byte) error {
	r, err := pkix.ParseRequest(data, nil)
	if err != nil {
		return err
	}
	l.out.CertificateRequests = append(l.out.CertificateRequests, r)
	return nil
}

func (l *loader) ocspResponse(data []byte) error {
	r, err := pkix.ParseOCSPResponse(data, nil)
	if err != nil {
		return err
	}
	l.out.OCSPResponses = append(l.out.OCSPResponses, r)
	return nil
}

// asn1 loads one binary structure.
func (l *loader) asn1(data []byte) error {
	var convert func([]byte, policy.Limits) (*pkcs8.PrivateKeyInfo, error)
	data = bytes.Clone(data)
	switch l.outline(data) {
	case kindCertificate:
		return l.certificate(data)
	case kindCRL:
		return l.expect(data, kindCRL, l.crl)
	case kindCSR:
		return l.expect(data, kindCSR, l.request)
	case kindOCSP:
		return l.expect(data, kindOCSP, l.ocspResponse)
	case kindAttributeCertificate:
		return errs.New(errs.ErrUnsupported, "onecrypto: attribute certificates are not loaded")
	case kindPKCS12:
		return l.pkcs12(data)
	case kindPKCS8:
		convert = pkcs8.Parse
	case kindSEC1:
		convert = pkcs8.FromSEC1
	case kindRSAPrivate:
		convert = pkcs8.FromPKCS1
	case kindDSAPrivate:
		convert = pkcs8.FromDSA
	case kindRSAPublic:
		return l.rsaPublicKey(data)
	case kindPublicKey:
		return l.publicKey(data)
	case kindEncryptedKey:
		return l.encryptedKey(data, "encrypted private key")
	case kindContentInfo:
		return l.contentInfo(data)
	default:
		return unrecognized("ASN.1 structure")
	}
	info, err := convert(data, l.limits)
	if err != nil {
		return err
	}
	return l.privateKey(info)
}
