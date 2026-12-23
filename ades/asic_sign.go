package ades

// Making containers, and raising and archiving what they hold.

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/subtle"
	"fmt"
	"slices"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// NewASiC returns a container of the files, to be signed or time-stamped. typ
// zero means ASiC-S for one file and ASiC-E for more.
func NewASiC(typ ASiCType, files []ASiCFile) (*ASiC, error) {
	if typ == 0 {
		typ = ASiCExtended
		if len(files) == 1 {
			typ = ASiCSimple
		}
	}
	if typ > ASiCExtended || len(files) == 0 || typ == ASiCSimple && len(files) != 1 {
		return nil, formatError("ASiC-S holds one file, ASiC-E one or more")
	}
	a := &ASiC{Type: typ, limits: ASiCLimits{}.withDefaults(), MimeType: mimeASiCE}
	if typ == ASiCSimple {
		a.MimeType = mimeASiCS
	}
	seen := map[string]bool{}
	for _, f := range files {
		if err := checkName(f.Name, a.limits.NameLength); err != nil {
			return nil, err
		}
		if !isDataName(f.Name) || f.Name[len(f.Name)-1] == '/' || seen[f.Name] {
			return nil, formatError("a data file has a reserved or repeated name")
		}
		seen[f.Name] = true
		a.Files = append(a.Files, f)
	}
	return a, nil
}

// objects returns the data files to be signed: those named, or all.
func (a *ASiC) objects(names []string) ([]ASiCFile, error) {
	all := a.DataFiles()
	if len(names) == 0 {
		if len(all) == 0 {
			return nil, formatError("the container has no data file")
		}
		return all, nil
	}
	var out []ASiCFile
	for _, n := range names {
		data, ok := a.File(n)
		if !ok || !isDataName(n) {
			return nil, formatError("the container has no data file of this name")
		}
		out = append(out, ASiCFile{n, data})
	}
	if a.Type == ASiCSimple && len(out) != 1 {
		return nil, formatError("ASiC-S holds one file")
	}
	return out, nil
}

func (a *ASiC) add(name string, data []byte) {
	for i, f := range a.Files {
		if f.Name == name {
			a.Files[i].Data = data
			return
		}
	}
	a.Files = append(a.Files, ASiCFile{name, data})
}

// freeName returns the next unused name of the pattern, numbered from 001. An
// ASiC-S container has one evidence file, without a number.
func (a *ASiC) freeName(stem, extension string) (string, error) {
	for i := 1; i <= 1000; i++ {
		name := fmt.Sprintf("%s%s%03d%s", metaInf, stem, i, extension)
		if _, ok := a.File(name); !ok {
			return name, nil
		}
	}
	return "", limited("signature count")
}

func (a *ASiC) evidenceName(stem, plural, extension string) (string, error) {
	if a.Type != ASiCSimple {
		return a.freeName(stem+plural, extension)
	}
	if len(a.Evidence()) > 0 {
		return "", unsupported("an ASiC-S container has one signature or time-stamp file")
	}
	return metaInf + stem + plural + extension, nil
}

// signedContent returns what a new signature or token in the entry evidence is
// over: the file of ASiC-S, or a new manifest, which is returned to be added.
func (a *ASiC) signedContent(evidence, mimeType string, names []string, hash crypto.Hash) (content []byte, manifest string, err error) {
	files, err := a.objects(names)
	if err != nil {
		return nil, "", err
	}
	if a.Type == ASiCSimple {
		return files[0].Data, "", nil
	}
	if manifest, err = a.freeName("ASiCManifest", ".xml"); err != nil {
		return nil, "", err
	}
	content, err = NewASiCManifest(evidence, mimeType, files, hash, "")
	return content, manifest, err
}

// SignCAdES adds a CAdES signature over the named data files, or all of them.
// opts is as for [SignCAdES]; Detached is implied.
func (a *ASiC) SignCAdES(ctx context.Context, names []string, signer cms.Signer, opts *CAdESOptions) error {
	var o CAdESOptions
	if opts != nil {
		o = *opts
	}
	o.Detached = true
	name, err := a.evidenceName("signature", "", ".p7s")
	if err != nil {
		return err
	}
	content, manifest, err := a.signedContent(name, mimeCMS, names, 0)
	if err != nil {
		return err
	}
	signature, err := SignCAdES(ctx, content, signer, &o)
	if err != nil {
		return err
	}
	a.add(name, signature)
	if manifest != "" {
		a.add(manifest, content)
	}
	return nil
}

// SignXAdES adds a XAdES signature over the named data files, or all of them.
// opts is as for [SignXAdES]; what is signed and where is set by the
// container.
func (a *ASiC) SignXAdES(ctx context.Context, names []string, signer xmldsig.Signer, opts *XAdESOptions) error {
	var o XAdESOptions
	if opts != nil {
		o = *opts
	}
	files, err := a.objects(names)
	if err != nil {
		return err
	}
	name, err := a.evidenceName("signature", "s", ".xml")
	if err != nil {
		return err
	}
	o.Form, o.URI, o.References, o.ParentID, o.Objects = Enveloped, "", nil, "", nil
	o.MimeTypes = map[string]string{}
	o.Resolver = a.resolver()
	for _, f := range files {
		uri := entryURI(f.Name)
		o.References = append(o.References, xmldsig.SignReference{URI: uri})
		o.MimeTypes[uri] = mimeTypeOf(f.Name)
	}
	if o.Validation != nil {
		v := *o.Validation
		v.Resolver = o.Resolver
		o.Validation = &v
	}
	root := []byte(`<asic:XAdESSignatures xmlns:asic="` + nsASiC + `"></asic:XAdESSignatures>`)
	signed, err := SignXAdES(ctx, root, signer, &o)
	if err != nil {
		return err
	}
	a.add(name, signed)
	if a.Type == ASiCExtended {
		a.writeODFManifest()
	}
	return nil
}

// writeODFManifest lists the data files and their types, as readers of the
// OpenDocument form expect (EN 319 162-1 section 4.4.3).
func (a *ASiC) writeODFManifest() {
	const ns = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"
	w := &xmlWriter{}
	w.open("manifest:manifest", "xmlns:manifest", ns, "manifest:version", "1.2")
	entry := func(name, mime string) {
		w.open("manifest:file-entry", "manifest:full-path", name, "manifest:media-type", mime)
		w.close("manifest:file-entry")
	}
	entry("/", mimeASiCE)
	for _, f := range a.DataFiles() {
		entry(f.Name, mimeTypeOf(f.Name))
	}
	w.close("manifest:manifest")
	a.add(odfManifestName, w.b)
}

// A container signs its own files: content from the caller would be passed
// over.
var errASiCContent = formatError("content was supplied for a container, which holds what it signs")

// requestToken obtains a time-stamp over data and checks it, and its authority
// too when the options have trust anchors.
func requestToken(ctx context.Context, opts *AugmentOptions, data []byte) ([]byte, error) {
	if opts.Timestamper == nil {
		return nil, ErrValidationData
	}
	hash := cmp.Or(opts.TimestampHash, crypto.SHA256)
	if _, err := hashOID(hash); err != nil {
		return nil, err
	}
	token, err := opts.Timestamper.Timestamp(ctx, hash, digest(hash, data))
	if err != nil {
		return nil, err
	}
	// The authority's clock is read now, after it answered.
	o := opts.Validation.clone()
	given, err := callerEvidence(&o)
	if err != nil {
		return nil, err
	}
	c := newExamination(&o, given, &Outcome{})
	t, err := c.val.token(token, stampedOctets(func() ([]byte, error) { return data, nil }), o.Time)
	if err != nil {
		return nil, err
	}
	if o.hasRoots() || o.TrustedLists != nil {
		if p := c.val.path(t.signer, pathQuery{at: o.Time, purpose: forTimestamping}); p.status != ChainTrusted || p.revocation == RevocationRevoked {
			return nil, p.err
		}
	}
	return token, nil
}

// Timestamp adds a time-stamp over the named data files, or all of them, with
// no signature. opts needs a Timestamper. Nobody signs what is added this way:
// [VerifyASiC] refuses a container that has time-stamps and no signature unless
// VerifyOptions.AllowTimestampOnlyFiles is set.
func (a *ASiC) Timestamp(ctx context.Context, names []string, opts *AugmentOptions) error {
	var o AugmentOptions
	if opts != nil {
		o = *opts
	}
	if o.Content != nil {
		return errASiCContent
	}
	name, err := a.evidenceName("timestamp", "", ".tst")
	if err != nil {
		return err
	}
	content, manifest, err := a.signedContent(name, mimeToken, names, o.TimestampHash)
	if err != nil {
		return err
	}
	token, err := requestToken(ctx, &o, content)
	if err != nil {
		return err
	}
	a.add(name, token)
	if manifest != "" {
		a.add(manifest, content)
	}
	return nil
}

// Augment raises every signature of the container to a level, as
// [AugmentCAdES] and [AugmentXAdES] do. It changes signature files, so an
// archive manifest that lists them would no longer hold: such a container is
// refused; renew it with [ASiC.Archive].
func (a *ASiC) Augment(ctx context.Context, level Level, opts *AugmentOptions) error {
	var o AugmentOptions
	if opts != nil {
		o = *opts
	}
	if o.Content != nil {
		return errASiCContent
	}
	if _, ok := a.File(latestArchive); ok {
		return unsupported("the signatures of an archived container are not changed")
	}
	// The new files are kept back until all are made.
	changed := map[string][]byte{}
	for _, e := range a.Evidence() {
		data, _ := a.File(e.File)
		switch e.Kind {
		case EvidenceCAdES:
			content, err := a.contentOf(e.File)
			if err != nil {
				return err
			}
			x := o
			x.Content = content
			if changed[e.File], err = AugmentCAdES(ctx, data, level, &x); err != nil {
				return err
			}
		case EvidenceXAdES:
			x := o
			x.Validation.Resolver, x.Validation.Transforms = a.resolver(), nil
			out, err := AugmentXAdES(ctx, data, level, &x)
			if err != nil {
				return err
			}
			changed[e.File] = out
		}
	}
	if len(changed) == 0 {
		return ErrNoSignatures
	}
	for name, data := range changed {
		a.add(name, data)
	}
	return nil
}

// contentOf returns what the signature file is over, and fails when that is a
// manifest whose files do not have the digests it states.
func (a *ASiC) contentOf(file string) ([]byte, error) {
	files := a.index()
	for _, f := range a.Files {
		if !isManifestName(f.Name, "ASiCManifest") {
			continue
		}
		m, err := ParseASiCManifest(f.Data, xmldsig.Limits{})
		if err != nil || m.Signature != file {
			continue
		}
		for _, o := range m.Objects {
			data, ok := files[o.Name]
			hash := digestHash(o.DigestAlgorithm)
			switch {
			case !ok:
				return nil, formatError("a manifest names a file that is not there")
			case hash == 0 || !hash.Available() || hash == crypto.SHA1:
				return nil, unsupported("digest algorithm of a manifest reference")
			case subtle.ConstantTimeCompare(digest(hash, data), o.Digest) != 1:
				return nil, tampered("a file does not have the digest its manifest states")
			}
		}
		return f.Data, nil
	}
	if list := a.DataFiles(); a.Type == ASiCSimple && len(list) == 1 {
		return list[0].Data, nil
	}
	return nil, formatError("nothing says what a signature file is over")
}

// Archive adds a long-term archive manifest over everything in the container,
// with its time-stamp, keeping earlier ones as the chain (EN 319 162-1 annex
// A.7). Signatures should first hold their validation data, at level B-LT.
//
// When opts.Validation has trust anchors, the data needed to verify the
// previous archive time-stamp is added to its token first.
func (a *ASiC) Archive(ctx context.Context, opts *AugmentOptions) error {
	var o AugmentOptions
	if opts != nil {
		o = *opts
	}
	if o.Content != nil {
		return errASiCContent
	}
	if o.Timestamper == nil {
		return ErrValidationData
	}
	if len(a.Evidence()) == 0 {
		return ErrNoSignatures
	}
	// Work on a copy, so that a failure leaves the container as it was.
	next := *a
	next.Files = slices.Clone(a.Files)
	previous := ""
	if data, ok := next.File(latestArchive); ok {
		m, err := ParseASiCManifest(data, xmldsig.Limits{})
		if err != nil {
			return err
		}
		if o.Validation.hasRoots() || o.Validation.TrustedLists != nil {
			if err := next.completeToken(m.Signature, data, &o); err != nil {
				return err
			}
		}
		if previous, err = next.freeName("ASiCArchiveManifest", ".xml"); err != nil {
			return err
		}
		i := slices.IndexFunc(next.Files, func(f ASiCFile) bool { return f.Name == latestArchive })
		next.Files[i].Name = previous
	}
	name, err := next.freeName("timestamp", ".tst")
	if err != nil {
		return err
	}
	var files []ASiCFile
	for _, f := range next.Files {
		if f.Name != mimetypeName {
			files = append(files, f)
		}
	}
	manifest, err := NewASiCManifest(name, mimeToken, files, o.TimestampHash, previous)
	if err != nil {
		return err
	}
	token, err := requestToken(ctx, &o, manifest)
	if err != nil {
		return err
	}
	next.add(name, token)
	next.add(latestArchive, manifest)
	*a = next
	return nil
}

// completeToken adds to the token in the entry name what is needed to verify
// its authority later.
func (a *ASiC) completeToken(name string, content []byte, opts *AugmentOptions) error {
	token, ok := a.File(name)
	if !ok {
		return formatError("the token of the archive manifest is missing")
	}
	o := opts.Validation.clone()
	given, err := callerEvidence(&o)
	if err != nil {
		return err
	}
	c := newExamination(&o, given, &Outcome{})
	t, err := c.val.token(token, stampedOctets(func() ([]byte, error) { return content, nil }), o.Time)
	if err != nil {
		return err
	}
	p := c.val.path(t.signer, pathQuery{at: o.Time, purpose: forTimestamping})
	switch {
	case p.status != ChainTrusted || p.revocation == RevocationRevoked:
		return p.err
	case p.revocation != RevocationGood:
		return c.shortOfData()
	}
	var add cms.Additions
	for _, x := range slices.Concat(p.chain, p.signers) {
		if x.x != nil {
			add.Certificates = append(add.Certificates, x.x)
		}
	}
	for _, x := range p.crls {
		add.CRLs = append(add.CRLs, x.raw)
	}
	for _, x := range p.ocsps {
		add.OCSPResponses = append(add.OCSPResponses, x.raw)
	}
	out, err := cms.Augment(token, add, o.Policy.Limits)
	if err != nil {
		return err
	}
	if !bytes.Equal(out, token) {
		a.add(name, out)
	}
	return nil
}
