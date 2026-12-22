package inventory

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

func (f *fixer) resign(data []byte) error {
	if f.q.Timestamp != nil && (bytes.HasPrefix(data, []byte("%PDF-")) || isPGPSignature(data)) {
		return refuse(UnsupportedInput, "only a new CMS signature is time-stamped")
	}
	switch {
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return f.resignPDF(data)
	case isPGPSignature(data):
		return f.resignPGP(data)
	}
	return f.resignCMS(data)
}

func (f *fixer) cmsVerify(msg []byte, content []byte, detached bool) error {
	o := &cms.VerifyOptions{SignatureOnly: true, Time: f.q.Time, Policy: f.policy}
	var err error
	if detached {
		_, err = cms.VerifyDetached(bytes.NewReader(msg), bytes.NewReader(content), o)
	} else {
		_, _, err = cms.VerifyBytes(msg, o)
	}
	return err
}

// original decides what a failed check of the old signature means.
func (f *fixer) original(err error) error {
	switch {
	case err == nil:
	case f.q.Force == "":
		return &FixError{InvalidOriginal, err}
	default:
		f.say("the old signature does not verify; forced: " + f.q.Force)
	}
	return nil
}

func (f *fixer) resignCMS(data []byte) error {
	var label string
	msg := data
	if b, _ := pem.Decode(data); b != nil {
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
	content := sd.Content
	if sd.Detached {
		if f.q.Content == "" {
			return refuse(MissingInput, "a detached signature needs its content")
		}
		if content, err = f.read(f.q.Content); err != nil {
			return err
		}
	}
	if err := f.original(f.cmsVerify(msg, content, sd.Detached)); err != nil {
		return err
	}
	signer, made, err := f.cmsSigner(sd)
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
		return f.addKey(keySuffix, made.key, false)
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
	f.say("the new signature is time-stamped; trust in the authority is not judged")
	return msg, nil
}

type identity struct {
	certificate []byte // PEM
	key         crypto.PrivateKey
}

// cmsSigner is the signer the request names, or a new one for the subject of
// the old message's first signer.
func (f *fixer) cmsSigner(sd *cms.SignedData) (cms.Signer, *identity, error) {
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
	s := sd.Signers[0]
	var old *pkix.Certificate
	for _, c := range sd.Certificates {
		id, ok := c.SubjectKeyID()
		if s.SerialNumber != nil && s.Issuer != nil && c.SerialNumber.Cmp(s.SerialNumber) == 0 &&
			bytes.Equal(c.Issuer.Raw, s.Issuer.Raw) || ok && s.SubjectKeyID != nil && bytes.Equal(id, s.SubjectKeyID) {
			old = c
			break
		}
	}
	if old == nil {
		return none, nil, refuse(MissingInput, "the message lacks the old signer's certificate: name a signer")
	}
	var ca *pkix.Certificate
	var caKey crypto.Signer
	var err error
	if f.q.CACertificate != "" || f.q.CAKey != "" {
		if ca, caKey, err = f.loadCA(); err != nil {
			return none, nil, err
		}
		// The message's certificate is only as good as whoever sent it.
		if err := f.vouched(ca, old, true); err != nil {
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

// resignPDF checks the old signatures of a PDF file. Adding one is an
// incremental update of the document, which this package does not write.
func (f *fixer) resignPDF(data []byte) error {
	found := pdfSignatures(data, 64)
	if len(found) == 0 {
		return refuse(UnsupportedInput, "the file has no signature that can be read")
	}
	for _, s := range found {
		if s.covered == nil {
			return refuse(InvalidOriginal, "a signature has no usable byte range")
		}
		if err := f.original(f.cmsVerify(s.message, s.covered, true)); err != nil {
			return err
		}
	}
	return refuse(UnsupportedInput, "signing a PDF file is not part of this package")
}

func isPGPSignature(data []byte) bool {
	if a, err := packet.DecodeArmor(data, nil); err == nil {
		return a.Type == "PGP SIGNATURE"
	}
	if len(data) == 0 || data[0]&0x80 == 0 {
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

func (f *fixer) resignPGP(data []byte) error {
	old := data
	armored := false
	if a, err := packet.DecodeArmor(data, nil); err == nil {
		old, armored = a.Data, true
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
	var trusted openpgp.Keyring
	for _, name := range f.q.VerifyCertificates {
		ring, err := f.keyring(name)
		if err != nil {
			return err
		}
		trusted = append(trusted, ring...)
	}
	if len(trusted) == 0 && f.q.Force == "" {
		return refuse(MissingInput, "no certificate to check the old signature against")
	}
	_, err = openpgp.VerifyDetached(bytes.NewReader(data), bytes.NewReader(content),
		&openpgp.VerifyOptions{Certificates: trusted, Time: f.q.Time, Policy: f.policy})
	if err := f.original(err); err != nil {
		return err
	}
	ring, err := f.keyring(f.q.SignerKey)
	if err != nil {
		return err
	}
	if len(ring) != 1 || !ring[0].HasSecret() {
		return refuse(WrongKey, "the signer key file holds no single secret key")
	}
	var signed bytes.Buffer
	err = openpgp.SignDetached(&signed, bytes.NewReader(content), []openpgp.Signer{{Certificate: ring[0]}},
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
