package ades

import (
	"crypto"
	"errors"
	"hash"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// VerifyCAdES verifies every signer of a CMS SignedData as a CAdES signature
// (EN 319 122-1). For a detached signature content is the signed octets, read
// once; for an attached one it must be nil, also when it holds the same octets. Counter-signatures are not
// evaluated.
//
// The error is nil only when each signature is TotalPassed. The result is
// returned with the error whenever signatures were looked at. A detached
// signature verified without its content is Indeterminate with
// SignedDataNotFound.
func VerifyCAdES(message []byte, content io.Reader, opts *VerifyOptions) (*CAdESResult, error) {
	o := opts.clone()
	given, err := callerEvidence(&o)
	if err != nil {
		return nil, err
	}
	d, err := parseCAdES(message, &o)
	if err != nil {
		return nil, err
	}
	return d.verify(content, &o, given)
}

// verify verifies every signer of a parsed message.
func (d *cadesDocument) verify(content io.Reader, o *VerifyOptions, given *evidence) (*CAdESResult, error) {
	if content != nil && !d.sd.Detached {
		return nil, formatError("content was supplied for a signature that holds its own")
	}
	if err := d.verifyIntegrity(content, o, given); err != nil {
		return nil, err
	}
	res := &CAdESResult{ContentType: d.sd.ContentType, Detached: d.sd.Detached}
	var failure error
	sound := true
	for i, si := range d.sd.Signers {
		c, err := d.examine(si, o, given)
		if err != nil {
			return nil, err
		}
		failure = first(failure, c.verdict(i))
		sound = sound && c.out.Integrity == Passed
		res.Signatures = append(res.Signatures, c.result)
	}
	if sound && !d.sd.Detached {
		res.Content = d.sd.Content
	}
	return res, failure
}

// contentHashes returns the hash functions under which time-stamps of the
// message take the content.
func (d *cadesDocument) contentHashes(limits policy.Limits) []crypto.Hash {
	out := []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}
	add := func(h crypto.Hash) {
		if h != 0 && h.Available() && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	// Bounded: each token is parsed once, and there are only so many.
	left := maxDocumentStamps
	for _, si := range d.sd.Signers {
		for _, a := range si.SignedAttributes {
			if !a.Type.Equal(oidContentTimestamp) {
				continue
			}
			for _, v := range a.Values {
				if left--; left < 0 || len(v) > maxToken {
					return out
				}
				if sd, err := cms.ParseSignedData(v, limits); err == nil {
					if h, err := tokenHash(sd); err == nil {
						add(h)
					}
				}
			}
		}
		for _, a := range si.UnsignedAttributes {
			if !a.Type.Equal(oidArchiveTimestampV3) {
				continue
			}
			for _, v := range a.Values {
				if left--; left < 0 {
					return out
				}
				if x, err := readIndex(v, limits); err == nil {
					add(x.hash)
				}
			}
		}
	}
	return out
}

// verifyIntegrity checks the signature of every signer and takes the digests
// of the content.
func (d *cadesDocument) verifyIntegrity(content io.Reader, o *VerifyOptions, given *evidence, more ...crypto.Hash) error {
	d.integrity = map[*cms.SignerInfo]*cms.SignerResult{}
	if d.sd.Detached && content == nil {
		return nil
	}
	hashes := map[crypto.Hash]hash.Hash{}
	var writers []io.Writer
	for _, h := range append(d.contentHashes(o.Policy.Limits), more...) {
		if hashes[h] == nil {
			hashes[h] = h.New()
			writers = append(writers, hashes[h])
		}
	}
	all := io.MultiWriter(writers...)
	v := &cms.VerifyOptions{SignatureOnly: true, Policy: o.Policy, Time: o.Time}
	var certificates []*pkix.Certificate
	for _, c := range given.certs {
		certificates = append(certificates, c.full)
	}
	// Certificates the signature itself holds in attributes may be the
	// signer's too.
	for _, si := range d.sd.Signers {
		c := &cadesExam{examination: &examination{ev: &evidence{read: given.read}}, si: si}
		c.collectValues()
		for _, x := range c.ev.certs {
			certificates = append(certificates, x.full)
		}
	}
	v.PKIXCertificates = certificates
	var res *cms.Result
	var err error
	if d.sd.Detached {
		res, err = d.sd.VerifyDetached(io.TeeReader(content, all), v)
	} else {
		if _, err := all.Write(d.sd.Content); err != nil {
			return err
		}
		res, err = d.sd.Verify(v)
	}
	if res == nil || len(res.Signers) != len(d.sd.Signers) {
		if err == nil {
			err = formatError("the message could not be verified")
		}
		return err
	}
	d.content = map[crypto.Hash][]byte{}
	for h, sum := range hashes {
		d.content[h] = sum.Sum(nil)
	}
	for i, r := range res.Signers {
		d.integrity[d.sd.Signers[i]] = r
	}
	return nil
}

// examine verifies one signer.
func (d *cadesDocument) examine(si *cms.SignerInfo, o *VerifyOptions, given *evidence) (*cadesExam, error) {
	result := &CAdESSignature{Signer: si}
	c := &cadesExam{examination: newExamination(o, given, &result.Outcome), doc: d, si: si, result: result}
	c.out.value = si.Signature
	collectCMS(c.ev, d.sd)
	c.collectValues()
	if err := c.collectStamps(); err != nil {
		return nil, err
	}
	c.run(nil)
	c.finish()
	return c, nil
}

// run verifies the signer. pdf is set when the message is the signature of a
// PDF file.
func (c *cadesExam) run(pdf *pdfClaims) {
	r := c.doc.integrity[c.si]
	if r == nil {
		c.fail(Indeterminate, SignedDataNotFound, errs.New(errs.ErrFormat, "ades: the signature is detached and its content was not supplied"))
		c.timestamps()
		return
	}
	c.noteWeak(r.Warnings)
	named := c.integrity(r)
	var leaf *certificate
	if r.PKIXCertificate != nil {
		var err error
		if leaf, err = c.ev.addCertificate(r.PKIXCertificate.Raw, true); err != nil {
			c.ev.note(err)
		}
	}
	switch {
	case leaf == nil:
		c.out.SigningCertificate = Failed
		c.fail(Indeterminate, NoSigningCertificateFound, errs.New(errs.ErrWrongKey, "ades: no certificate of the signer is at hand"))
	case !named && !c.opts.AllowUnreferencedCertificate:
		c.out.SigningCertificate = Failed
		c.fail(Indeterminate, NoSigningCertificateFound, errs.New(errs.ErrWrongKey, "ades: no signed reference to the certificate of the signer"))
		leaf = nil
	}
	if c.signer = leaf; leaf != nil {
		c.out.Certificate, c.out.PKIXCertificate = leaf.x, leaf.full
	}
	signed := c.out.Integrity == Passed
	if signed {
		c.properties()
		if pdf != nil && !pdf.time.IsZero() {
			c.out.SigningTime = pdf.time
		}
		c.constraints()
	}
	c.baseline = signed && named && c.out.SigningCertificate == Passed
	if pdf == nil {
		c.baseline = c.baseline && !c.out.SigningTime.IsZero()
	} else {
		// EN 319 142-1 section 6.3: the time of a PDF signature is in M, and
		// there is no signing-time attribute.
		_, timed := c.si.SigningTime()
		c.baseline = c.baseline && !timed && pdf.subFilter == SubFilterCAdES
	}
	c.timestamps()
	c.reliable()
	c.certificate()
	c.level()
}

// integrity sets Integrity and SigningCertificate from the signature check,
// and reports whether the signer signed a reference to its certificate.
func (c *cadesExam) integrity(r *cms.SignerResult) (named bool) {
	_, v1 := c.si.SignedAttribute(cms.OIDAttributeSigningCertificate)
	_, v2 := c.si.SignedAttribute(cms.OIDAttributeSigningCertificateV2)
	named = v1 || v2
	var signature, content bool
	bound := Passed
	sound := true
	for _, check := range r.Checks {
		failed := check.Status == cms.CheckFailed || check.Status == cms.CheckUnsupported
		switch check.Rule {
		case "signature":
			signature = !failed
		case "signing-certificate":
			if failed {
				bound = Failed
			}
		case "message-digest", "content-type", "attributes", "stripped-attributes", "algorithm-protection", "signing-time":
			content = content || failed
		case "digest-algorithm", "policy":
			sound = sound && !failed
		}
	}
	c.out.Integrity = Failed
	if r.SignatureValid || signature && !content && sound {
		c.out.Integrity = Passed
	}
	switch {
	case !named:
		c.out.SigningCertificate = NotChecked
	case c.out.Integrity == Passed:
		c.out.SigningCertificate = bound
	default:
		c.out.SigningCertificate = Failed
		if signature && bound == Passed {
			c.out.SigningCertificate = Passed
		}
	}
	if r.SignatureValid {
		return named
	}
	var e *cms.SignerError
	if !errors.As(r.SignatureError, &e) {
		c.fail(TotalFailed, FormatFailure, r.SignatureError)
		return named
	}
	switch {
	case errors.Is(e.Err, errs.ErrUnsupported), errors.Is(e.Err, errs.ErrPolicy):
		c.fail(Indeterminate, CryptoConstraintsFailure, e)
	case e.Rule == "message-digest":
		c.fail(TotalFailed, HashFailure, e)
	case e.Rule == "signature":
		c.fail(TotalFailed, SigCryptoFailure, e)
	case e.Rule == "signing-certificate" && errors.Is(e.Err, errs.ErrTampered):
		c.fail(TotalFailed, SigConstraintsFailure, e)
	case e.Rule == "signer-certificate":
		c.fail(Indeterminate, NoSigningCertificateFound, e)
	default:
		c.fail(TotalFailed, FormatFailure, e)
	}
	return named
}
