package inventory

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

func (f *fixer) resign(data []byte) error {
	if f.q.Timestamp != nil && isPGPSignature(data) {
		return refuse(UnsupportedInput, "only a new CMS signature is time-stamped")
	}
	switch {
	case bytes.HasPrefix(data, []byte("%PDF-")):
		if f.q.Content != "" {
			return refuse(UnsupportedInput, "a PDF file carries what it signs: name no content")
		}
		return f.resignPDF(data)
	case cleartext(data) != nil:
		return f.resignCleartext(cleartext(data))
	case isPGPSignature(data):
		return f.resignPGP(data)
	}
	return f.resignCMS(data)
}

func (f *fixer) cmsVerify(msg []byte, content io.Reader, detached bool) (*cms.Result, error) {
	o := &cms.VerifyOptions{SignatureOnly: true, Time: f.q.Time, Policy: f.policy}
	if detached {
		return cms.VerifyDetached(bytes.NewReader(msg), content, o)
	}
	_, result, err := cms.VerifyBytes(msg, o)
	return result, err
}

// signerVouchers are the certificates that can vouch for the signer of an old
// signature: those of VerifyCertificates, and the certificate of the CA.
func (f *fixer) signerVouchers() ([]*pkix.Certificate, error) {
	var ca *pkix.Certificate
	if f.q.CACertificate != "" {
		data, err := f.read(f.q.CACertificate)
		if err != nil {
			return nil, err
		}
		if ca, err = pkix.ParseCertificate(derOf(data, "CERTIFICATE"), nil); err != nil {
			return nil, &FixError{UnsupportedInput, err}
		}
	}
	return f.vouchers(ca)
}

// originalSigners names every signer of the old message in the report and
// refuses, unless forced, to sign for one the caller does not vouch for: a
// good signature shows only that somebody holds some key, and signing the
// content again would put the caller's name on whatever a stranger wrote.
func (f *fixer) originalSigners(sd *cms.SignedData, result *cms.Result, vouchers []*pkix.Certificate) error {
	for i, s := range sd.Signers {
		// The certificate the signature was checked with, not one that only
		// carries the same identifier.
		var c *pkix.Certificate
		valid := false
		if result != nil && i < len(result.Signers) {
			c, valid = result.Signers[i].PKIXCertificate, result.Signers[i].SignatureValid
		}
		var name string
		switch {
		case c != nil:
			name = fmt.Sprintf("%q, certificate SHA-256 %x", c.Subject.String(), sha256.Sum256(c.Raw))
		case s.Issuer != nil && s.SerialNumber != nil:
			name = fmt.Sprintf("unknown, issuer %q serial %x", s.Issuer.String(), s.SerialNumber)
		default:
			name = fmt.Sprintf("unknown, key identifier %x", s.SubjectKeyID)
		}
		if !valid {
			name += " (not verified)"
		}
		f.say("original signer: " + name)
		if err := f.acceptSigner(name, c, valid, vouchers); err != nil {
			return err
		}
	}
	return nil
}

// acceptSigner refuses, unless forced, to sign for the holder of c, the
// certificate of the original signer called name; valid says that the old
// signature verified with it.
func (f *fixer) acceptSigner(name string, c *pkix.Certificate, valid bool, vouchers []*pkix.Certificate) error {
	why := "nobody vouches for it"
	if valid && c != nil {
		if why = f.signerUnfit(c, vouchers); why == "" {
			f.sayValidity(c)
			return nil
		}
	}
	if f.q.Force == "" {
		return refuse(InvalidOriginal, "the original signer "+name+" is not accepted: "+why+
			"; name the signer's certificate in VerifyCertificates, or force")
	}
	f.forcedSigner = true
	f.say("this signer is not accepted (" + why + "); forced: " + f.q.Force)
	return nil
}

// original decides what a failed check of the old signature means.
func (f *fixer) original(err error) error {
	switch {
	case err == nil:
	case f.q.Force == "":
		return &FixError{InvalidOriginal, err}
	default:
		f.forcedSigner = true
		f.say("the old signature does not verify; forced: " + f.q.Force)
	}
	return nil
}

func (f *fixer) resignCMS(data []byte) error {
	var label string
	msg := data
	// The whole of the file is the message: what surrounded a block would be
	// neither judged nor kept.
	if pemutil.Text(data) != nil {
		b, err := pemutil.Sole(data)
		if err != nil {
			return &FixError{UnsupportedInput, err}
		}
		if b.Type != "CMS" && b.Type != "PKCS7" {
			return refuse(UnsupportedInput, "nothing here to sign again")
		}
		label, msg = b.Type, b.Bytes
	}
	sd, err := cms.ParseSignedData(msg, f.q.Limits)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	if len(sd.Signers) == 0 {
		return refuse(UnsupportedInput, "the message has no signature")
	}
	// What is signed again is what the caller named, so a named file is not
	// passed over for the content inside the message.
	if !sd.Detached && f.q.Content != "" {
		return refuse(UnsupportedInput, "the message carries its own content: name no content")
	}
	content := sd.Content
	if sd.Detached {
		if f.q.Content == "" {
			return refuse(MissingInput, "a detached signature needs its content")
		}
		if content, err = f.read(f.q.Content); err != nil {
			return err
		}
	}
	result, verifyErr := f.cmsVerify(msg, bytes.NewReader(content), sd.Detached)
	if err := f.original(verifyErr); err != nil {
		return err
	}
	vouchers, err := f.signerVouchers()
	if err != nil {
		return err
	}
	if err := f.originalSigners(sd, result, vouchers); err != nil {
		return err
	}
	// The names of the certificate the signature checked against.
	var oldSigner *pkix.Certificate
	if result != nil && len(result.Signers) > 0 {
		oldSigner = result.Signers[0].PKIXCertificate
	}
	signer, made, err := f.cmsSigner(oldSigner)
	if err != nil {
		return err
	}
	signed, err := cms.SignBytes(content, []cms.Signer{signer}, &cms.SignOptions{Detached: sd.Detached,
		ContentType: sd.ContentType, SigningTime: f.q.Time, Policy: f.policy})
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	if f.q.Timestamp != nil {
		if !f.q.Apply {
			f.say("the new signature would be time-stamped")
		} else if signed, err = f.timestamp(signed); err != nil {
			return err
		}
	}
	if f.q.Replace {
		f.say("the old signatures are removed")
	} else {
		if signed, err = addSigners(msg, signed); err != nil {
			return &FixError{UnsupportedInput, err}
		}
		f.say("kept " + strconv.Itoa(len(sd.Signers)) + " old signatures")
	}
	if label != "" {
		signed = pem.EncodeToMemory(&pem.Block{Type: label, Bytes: signed})
	}
	f.add(sameSuffix, signed, false)
	if made != nil {
		f.add(".cer", made.certificate, false)
		return f.addReplacement(keySuffix, made.key)
	}
	return nil
}

// timestamp adds a signature time-stamp (RFC 3161 Appendix A) to the one
// signer of a new message.
func (f *fixer) timestamp(msg []byte) ([]byte, error) {
	sd, err := cms.ParseSignedData(msg, f.q.Limits)
	if err != nil {
		return nil, &FixError{UnsupportedTarget, err}
	}
	digest := sha256.Sum256(sd.Signers[0].Signature)
	token, err := f.q.Timestamp(f.ctx, crypto.SHA256, digest[:])
	if err != nil {
		return nil, &FixError{MissingInput, err}
	}
	msg, err = cms.Augment(msg, cms.Additions{UnsignedAttributes: []cms.Attribute{
		{Type: oidTimeStampToken, Values: [][]byte{token}}}}, f.q.Limits)
	if err != nil {
		return nil, &FixError{UnsupportedTarget, err}
	}
	f.say("the new signature is time-stamped; this fix does not itself judge trust in the authority")
	return msg, nil
}

type identity struct {
	certificate []byte // PEM
	key         crypto.PrivateKey
}

// cmsSigner is the signer the request names, or a new one for the subject of
// old, the certificate of an old signature, which may be nil.
func (f *fixer) cmsSigner(old *pkix.Certificate) (cms.Signer, *identity, error) {
	var none cms.Signer
	if f.q.SignerCertificate != "" || f.q.SignerKey != "" {
		if f.q.SignerCertificate == "" || f.q.SignerKey == "" {
			return none, nil, refuse(MissingInput, "a signer takes both its certificate and its key")
		}
		data, err := f.read(f.q.SignerCertificate)
		if err != nil {
			return none, nil, err
		}
		cert, err := x509.ParseCertificate(derOf(data, "CERTIFICATE"))
		if err != nil {
			return none, nil, &FixError{UnsupportedInput, err}
		}
		key, _, err := f.signer(f.q.SignerKey)
		if err != nil {
			return none, nil, err
		}
		if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
			return none, nil, refuse(WrongKey, "the key is not that of the signer certificate")
		}
		return cms.Signer{Certificate: cert, Key: key}, nil, nil
	}
	if old == nil {
		return none, nil, refuse(MissingInput, "the message lacks the old signer's certificate: name a signer")
	}
	var ca *pkix.Certificate
	var caKey crypto.Signer
	var err error
	if f.q.CACertificate != "" || f.q.CAKey != "" {
		// Whoever wrote the file chose the certificate in it. What a CA of the
		// caller signs comes only from one that passed every check.
		if f.forcedSigner {
			return none, nil, refuse(InvalidOriginal, "force does not have a CA certify a signer that was not accepted: name a signer")
		}
		if ca, caKey, err = f.loadCA(); err != nil {
			return none, nil, err
		}
	}
	extensions, err := f.carried(old.Extensions, false, ca != nil)
	if err != nil {
		return none, nil, err
	}
	if bc, err := extensions.BasicConstraints(); err != nil || bc != nil && bc.CA {
		return none, nil, refuse(UnsupportedInput, "the old signer is a CA certificate: name a signer")
	}
	key, public, err := f.newKey(false)
	if err != nil {
		return none, nil, err
	}
	f.say(fmt.Sprintf("the new certificate takes the names of the signer %q, certificate SHA-256 %x",
		old.Subject.String(), sha256.Sum256(old.Raw)))
	signingKey := key.(crypto.Signer)
	if ca == nil {
		caKey = signingKey
		f.say("the new signer certificate is self-signed: whoever verifies has to trust it directly")
	}
	info, err := pkix.NewPublicKeyInfo(public)
	if err != nil {
		return none, nil, failed(UnsupportedTarget, err)
	}
	t := &pkix.CertificateTemplate{Subject: old.Subject, PublicKey: info, NotBefore: f.q.Time,
		NotAfter: f.q.Time.Add(max(old.NotAfter.Sub(old.NotBefore), 24*time.Hour)), Extensions: extensions}
	if ca != nil && t.NotAfter.After(ca.NotAfter) {
		t.NotAfter = ca.NotAfter
	}
	made, err := pkix.CreateCertificate(t, ca, caKey, f.signatureOptions())
	if err != nil {
		return none, nil, failed(UnsupportedTarget, err)
	}
	cert, err := x509.ParseCertificate(made.Raw)
	if err != nil {
		return none, nil, &FixError{UnsupportedTarget, err}
	}
	return cms.Signer{Certificate: cert, Key: signingKey}, &identity{made.PEM(), key}, nil
}

func element(class der.Class, tag uint32, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := der.AppendHeader(nil, class, tag, true, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

type signedParts struct {
	oid, version, content                       []byte
	digests, certificates, revocations, signers [][]byte
}

func splitSigned(msg []byte) (signedParts, error) {
	var p signedParts
	bad := refuse(UnsupportedInput, "not a SignedData that can be added to")
	root, err := decodeDER(msg)
	if err != nil {
		return p, err
	}
	outer, err := root.Children()
	if err != nil || len(outer) != 2 {
		return p, bad
	}
	inner, err := outer[1].Explicit()
	if err != nil {
		return p, err
	}
	fields, err := inner.Children()
	if err != nil || len(fields) < 4 {
		return p, bad
	}
	p.oid, p.version, p.content = outer[0].Raw, fields[0].Content, fields[2].Raw
	raws := func(e der.Element) ([][]byte, error) {
		children, err := e.Children()
		if err != nil {
			return nil, err
		}
		out := make([][]byte, len(children))
		for i, c := range children {
			out[i] = c.Raw
		}
		return out, nil
	}
	if p.digests, err = raws(fields[1]); err != nil {
		return p, err
	}
	if p.signers, err = raws(fields[len(fields)-1]); err != nil {
		return p, err
	}
	for _, e := range fields[3 : len(fields)-1] {
		list, err := raws(e)
		if err != nil {
			return p, err
		}
		if e.IsContext(0) {
			p.certificates = list
		} else {
			p.revocations = list
		}
	}
	return p, nil
}

// addSigners puts the signers of added into msg. The old SignerInfos and the
// content keep their octets (RFC 5652 5.1, 5.3).
func addSigners(msg, added []byte) ([]byte, error) {
	old, err := splitSigned(msg)
	if err != nil {
		return nil, err
	}
	new, err := splitSigned(added)
	if err != nil {
		return nil, err
	}
	// A SET OF, sorted as DER wants it, without repeats.
	union := func(a, b [][]byte) [][]byte {
		all := append(slices.Clone(a), b...)
		slices.SortFunc(all, bytes.Compare)
		return slices.CompactFunc(all, bytes.Equal)
	}
	version := old.version
	if bytes.Compare(new.version, version) > 0 {
		version = new.version
	}
	fields := [][]byte{
		append(der.AppendHeader(nil, der.ClassUniversal, der.TagInteger, false, len(version)), version...),
		element(der.ClassUniversal, der.TagSet, union(old.digests, new.digests)...),
		old.content,
	}
	if c := union(old.certificates, new.certificates); len(c) > 0 {
		fields = append(fields, element(der.ClassContext, 0, c...))
	}
	if r := union(old.revocations, new.revocations); len(r) > 0 {
		fields = append(fields, element(der.ClassContext, 1, r...))
	}
	fields = append(fields, element(der.ClassUniversal, der.TagSet, union(old.signers, new.signers)...))
	return element(der.ClassUniversal, der.TagSequence, old.oid,
		element(der.ClassContext, 0, element(der.ClassUniversal, der.TagSequence, fields...))), nil
}

// pgpSigners names the signers of the old signatures in the report.
func (f *fixer) pgpSigners(result *openpgp.Result) {
	if result == nil {
		f.say("original signer: unknown")
		return
	}
	for _, s := range result.Signatures {
		if s.Status == openpgp.StatusValid && s.Signer != nil {
			id := ""
			if len(s.Signer.UserIDs) > 0 {
				id = s.Signer.UserIDs[0].ID
			}
			f.say(fmt.Sprintf("original signer: %q, key %X", id, s.Signer.Fingerprint()))
			continue
		}
		var claimed [][]byte
		if s.Packet != nil {
			fingerprints, ids := s.Packet.Issuers()
			claimed = append(fingerprints, ids...)
		}
		if len(claimed) == 0 {
			f.say("original signer: unknown (not verified)")
			continue
		}
		f.say(fmt.Sprintf("original signer: claimed to be key %X (not verified)", claimed[0]))
	}
}

// binaryPGP reports whether data is binary OpenPGP rather than armor: the first
// octet of a packet has its top bit set (RFC 9580 4.2).
func binaryPGP(data []byte) bool { return len(data) > 0 && data[0]&0x80 != 0 }

// armorOf returns the armored block of a text file, or nil. Armor inside binary
// data, packets or anything else, is part of that data and is not looked for.
func armorOf(data []byte) *packet.Armor {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if binaryPGP(data) || pemutil.Text(data) == nil {
		return nil
	}
	a, err := packet.DecodeArmor(data, nil)
	if err != nil {
		return nil
	}
	return a
}

// soleArmor refuses a text file that is not one armored block with only white
// space around it. What a fix writes replaces the whole file, so anything else
// in it, another block or other text, would be lost.
func soleArmor(data []byte) error {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if binaryPGP(data) {
		return nil
	}
	if _, err := packet.DecodeArmor(data, &packet.ArmorOptions{Strict: true}); err != nil {
		return refuse(UnsupportedInput, "the armored block is not alone in the file: what surrounds it would be lost")
	}
	return nil
}

func isPGPSignature(data []byte) bool {
	if a := armorOf(data); a != nil {
		return a.Type == "PGP SIGNATURE"
	}
	if !binaryPGP(data) {
		return false
	}
	p, err := packet.Parse(data, policy.Limits{})
	if err != nil || len(p) == 0 {
		return false
	}
	_, ok := p[0].Packet.(*packet.Signature)
	return ok
}

// keyring reads the OpenPGP certificates of a file.
func (f *fixer) keyring(name string) (openpgp.Keyring, error) {
	data, err := f.read(name)
	if err != nil {
		return nil, err
	}
	// The reader takes anything that is not binary OpenPGP for armor, and looks
	// for a block in it.
	if !binaryPGP(data) && pemutil.Text(data) == nil {
		return nil, refuse(UnsupportedInput, name+" holds no OpenPGP key")
	}
	ring, err := openpgp.ParseCertificates(data, f.q.Limits)
	if err != nil {
		return nil, &FixError{UnsupportedInput, err}
	}
	return ring, nil
}

func (f *fixer) passphraseFunc() openpgp.PassphraseFunc {
	if len(f.q.Password) == 0 {
		return nil
	}
	return func(*openpgp.Key) ([]byte, error) { return f.q.Password, nil }
}

// pgpTrusted reads the certificates the caller vouches for, which may be none
// only when forced.
func (f *fixer) pgpTrusted() (openpgp.Keyring, error) {
	var trusted openpgp.Keyring
	for _, name := range f.q.VerifyCertificates {
		ring, err := f.keyring(name)
		if err != nil {
			return nil, err
		}
		trusted = append(trusted, ring...)
	}
	if len(trusted) == 0 && f.q.Force == "" {
		return nil, refuse(MissingInput, "no certificate to check the old signature against")
	}
	return trusted, nil
}

// pgpSigner reads the key that makes the new signature.
func (f *fixer) pgpSigner() (*openpgp.Certificate, error) {
	ring, err := f.keyring(f.q.SignerKey)
	if err != nil {
		return nil, err
	}
	if len(ring) != 1 || !ring[0].HasSecret() {
		return nil, refuse(WrongKey, "the signer key file holds no single secret key")
	}
	return ring[0], nil
}

func (f *fixer) resignPGP(data []byte) error {
	old := data
	armored := false
	if a := armorOf(data); a != nil {
		if err := soleArmor(data); err != nil {
			return err
		}
		old, armored = a.Data, true
	}
	// What is verified here is what is kept below, octet for octet. Armor
	// within armor would be decoded once more by the verifier.
	if !binaryPGP(old) {
		return refuse(UnsupportedInput, "not an OpenPGP signature")
	}
	if f.q.Content == "" {
		return refuse(MissingInput, "a detached signature needs its content")
	}
	if f.q.SignerKey == "" {
		return refuse(MissingInput, "a new OpenPGP signature needs a signer key")
	}
	if f.q.Target != "" {
		return refuse(UnsupportedTarget, "an OpenPGP signature is made by the signer key named, not by a target")
	}
	content, err := f.read(f.q.Content)
	if err != nil {
		return err
	}
	trusted, err := f.pgpTrusted()
	if err != nil {
		return err
	}
	// Every signature, not just one of them: a stranger's beside a trusted one
	// would be carried along.
	result, err := openpgp.VerifyDetached(bytes.NewReader(old), bytes.NewReader(content),
		&openpgp.VerifyOptions{Signers: trusted, AllSignatures: true, Time: f.q.Time, Policy: f.policy})
	if err := f.original(err); err != nil {
		return err
	}
	f.pgpSigners(result)
	signer, err := f.pgpSigner()
	if err != nil {
		return err
	}
	var signed bytes.Buffer
	err = openpgp.SignDetached(&signed, bytes.NewReader(content), []openpgp.Signer{{Certificate: signer}},
		&openpgp.SignOptions{Time: f.q.Time, Policy: f.policy, Passphrase: f.passphraseFunc()})
	if err != nil {
		return failed(WrongKey, err)
	}
	out := signed.Bytes()
	if f.q.Replace {
		f.say("the old signatures are removed")
	} else {
		// A signature file may hold several (RFC 9580 10.4).
		out = append(slices.Clone(old), out...)
		f.say("kept the old signatures")
	}
	if armored {
		var b bytes.Buffer
		w, err := packet.NewArmorWriter(&b, "PGP SIGNATURE", nil)
		if err == nil {
			if _, err = w.Write(out); err == nil {
				err = w.Close()
			}
		}
		if err != nil {
			return failed(UnsupportedInput, err)
		}
		out = b.Bytes()
	}
	f.add(sameSuffix, out, false)
	return nil
}
