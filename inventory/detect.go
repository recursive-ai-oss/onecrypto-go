package inventory

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"path"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

func decodeDER(data []byte) (der.Element, error) { return der.Options{}.Decode(data) }

// cryptoNames are the file extensions under which something unreadable is
// worth a mention.
var cryptoNames = []string{".p7m", ".p7s", ".p7b", ".p7c", ".cer", ".crt", ".der", ".crl", ".csr", ".key", ".pem",
	".p12", ".pfx", ".pgp", ".gpg", ".asc", ".sig", ".pub", ".ors", ".tsr", ".tst", ".p8"}

func namedAsCrypto(location string) bool {
	return slices.Contains(cryptoNames, strings.ToLower(path.Ext(location)))
}

var pemStart = []byte("-----BEGIN ")

// detect tells the built-in formats apart by content.
func (s *scanner) detect(it *Item) {
	data := it.Data
	switch {
	case len(data) == 0:
		return
	case s.archive(it), s.mail(it):
		return
	case bytes.HasPrefix(data, []byte("%PDF-")):
		s.pdf(it)
		return
	case bytes.HasPrefix(data, []byte("SSHSIG")):
		s.sshSignature(it, data)
		return
	}
	if bytes.Contains(data, pemStart) {
		s.armored(it)
		return
	}
	if s.sshLines(it) || s.pgpBinary(it) {
		return
	}
	if data[0] == 0x30 {
		recognised, err := s.der(it, data)
		switch {
		case recognised:
			return
		case err != nil && (namedAsCrypto(it.Location) || len(data) > 1 && data[1] >= 0x80):
			s.problem(it.Location, err)
			return
		}
	}
	if namedAsCrypto(it.Location) {
		s.issue(it.Location, Unrecognised, "no known structure")
	}
}

// armored reads every PEM or OpenPGP armor block of a text.
func (s *scanner) armored(it *Item) {
	var starts []int
	for at := 0; len(starts) <= s.o.MaxMembers; {
		i := bytes.Index(it.Data[at:], pemStart)
		if i < 0 {
			break
		}
		if at+i == 0 || it.Data[at+i-1] == '\n' || it.Data[at+i-1] == '\r' {
			starts = append(starts, at+i)
		}
		at += i + len(pemStart)
	}
	if len(starts) > s.o.MaxMembers {
		s.issue(it.Location, LimitExceeded, "too many blocks")
		starts = starts[:s.o.MaxMembers]
	}
	for n, start := range starts {
		if !s.count(it.Location) {
			return
		}
		end := len(it.Data)
		if n+1 < len(starts) {
			end = starts[n+1]
		}
		s.block(it, it.Data[start:end])
	}
}

// block reads one block; text runs to the next one.
func (s *scanner) block(it *Item, text []byte) {
	line, _, _ := bytes.Cut(text[len(pemStart):], []byte("\n"))
	label, _, ok := strings.Cut(string(line[:min(len(line), 80)]), "-----")
	if !ok {
		s.issue(it.Location, Malformed, "broken PEM header")
		return
	}
	if strings.HasPrefix(label, "PGP ") {
		// The signed text of a cleartext signature is followed by the
		// signature in a block of its own.
		if label != "PGP SIGNED MESSAGE" {
			s.pgpArmor(it, text)
		}
		return
	}
	if label == "SSH SIGNATURE" {
		s.sshSignature(it, text)
		return
	}
	b, _ := pem.Decode(text)
	if b == nil || b.Type != label {
		s.issue(it.Location, Malformed, "broken PEM block")
		return
	}
	var err error
	switch label {
	case "CERTIFICATE", "X509 CERTIFICATE":
		err = s.certificate(it, b.Bytes)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		err = s.request(it, b.Bytes)
	case "X509 CRL":
		err = s.crl(it, b.Bytes)
	case "PRIVATE KEY":
		err = s.privateKey(it, b.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		err = s.encryptedKey(it, b.Bytes)
	case "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY":
		err = s.legacyKey(it, b, text)
	case "PUBLIC KEY":
		err = s.publicKey(it, b.Bytes)
	case "RSA PUBLIC KEY":
		var k any
		if k, err = x509.ParsePKCS1PublicKey(b.Bytes); err == nil {
			if u, ok := publicUse(k); ok {
				it.Add(Asset{Kind: PublicKey, Algorithms: []AlgorithmUse{u}})
			}
		}
	case "PKCS7", "CMS":
		err = s.cms(it, b.Bytes, 0)
	case "OPENSSH PRIVATE KEY":
		err = s.sshPrivateKey(it, text)
	}
	if err != nil {
		s.problem(it.Location, err)
	}
}

// der reads one DER or BER structure. It reports whether it knew it; if not,
// the error says why the data is no structure at all.
func (s *scanner) der(it *Item, data []byte) (bool, error) {
	l := s.o.Limits.WithDefaults()
	root, err := der.Options{MaxDepth: l.MaxDepth, MaxElements: l.MaxElements}.Decode(data)
	if err != nil {
		return false, err
	}
	if !root.IsUniversal(der.TagSequence) {
		return false, nil
	}
	f, err := root.Children()
	if err != nil {
		return false, err
	}
	if len(f) == 0 {
		return false, nil
	}
	report := func(err error) (bool, error) {
		if err != nil {
			s.problem(it.Location, err)
		}
		return true, nil
	}
	if f[0].IsUniversal(der.TagOID) {
		return report(s.cms(it, data, 0))
	}
	// A time-stamp response: a status, then the token.
	if len(f) == 2 && f[0].IsUniversal(der.TagSequence) && f[1].IsUniversal(der.TagSequence) {
		if status, err := f[0].Children(); err == nil && len(status) > 0 && status[0].IsUniversal(der.TagInteger) {
			if token, err := f[1].Children(); err == nil && len(token) == 2 && token[0].IsUniversal(der.TagOID) {
				return report(s.cms(it, f[1].Raw, 0))
			}
		}
	}
	if s.pkcs12(it, data) {
		return true, nil
	}
	// The rest have no mark of their own: the first that parses wins.
	for _, read := range []func(*Item, []byte) error{s.certificate, s.request, s.crl, s.ocsp,
		s.privateKey, s.encryptedKey, s.publicKey, s.otherPrivateKey} {
		if read(it, data) == nil {
			return true, nil
		}
	}
	return false, nil
}

func (s *scanner) certificate(it *Item, data []byte) error {
	c, err := pkix.ParseCertificate(data)
	if err != nil {
		return err
	}
	it.Add(certificateAsset(it.Location, c))
	return nil
}

func (s *scanner) request(it *Item, data []byte) error {
	r, err := pkix.ParseRequest(data)
	if err != nil {
		return err
	}
	a := Asset{Kind: CertificateRequest, Name: r.Subject.String(), Algorithms: []AlgorithmUse{keyUse(r.PublicKey)}}
	a.Algorithms = append(a.Algorithms, signatureUses(r.SignatureAlgorithm, nil)...)
	it.Add(a)
	return nil
}

func (s *scanner) crl(it *Item, data []byte) error {
	c, err := pkix.ParseCRL(data)
	if err != nil {
		return err
	}
	it.Add(Asset{Kind: RevocationList, Name: c.Issuer.String(), Algorithms: signatureUses(c.SignatureAlgorithm, nil)})
	return nil
}

func (s *scanner) ocsp(it *Item, data []byte) error {
	r, err := pkix.ParseOCSPResponse(data)
	if err != nil {
		return err
	}
	a := Asset{Kind: OCSPResponse}
	if r.Basic != nil {
		a.Algorithms = signatureUses(r.Basic.SignatureAlgorithm, nil)
	}
	it.Add(a)
	return nil
}

func (s *scanner) publicKey(it *Item, data []byte) error {
	k, err := pkix.ParsePublicKeyInfo(data)
	if err != nil {
		return err
	}
	u := keyUse(k)
	a := Asset{Kind: PublicKey, Algorithms: []AlgorithmUse{u}}
	if u.Role == policy.RoleKeyEstablishment {
		a.Usage = Encryption
	}
	it.Add(a)
	return nil
}

// parseFirst returns the first element of data.
func parseFirst(data []byte) ([]byte, []byte, error) {
	e, rest, err := der.Parse(data)
	return e.Raw, rest, err
}
