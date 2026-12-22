package pkix

import (
	"bytes"
	"encoding/pem"
	"iter"
	"math/big"
	"time"

	"recursiveai.org/go/onecrypto/der"
)

// CRL is a certificate revocation list (RFC 5280 5) as received, complete,
// delta or indirect.
//
// Parsing checks every entry but does not keep them apart from the received
// octets, so a large list costs little more than its own size. Read them with
// [CRL.Entries] or [CRL.Lookup]. A list says nothing until its signature, its
// issuer's authority, its scope and its times have been checked.
type CRL struct {
	// Raw is the whole list and RawTBS the signed part, both as received.
	Raw, RawTBS        []byte
	Version            int
	SignatureAlgorithm AlgorithmIdentifier
	Issuer             Name
	ThisUpdate         time.Time
	// NextUpdate is zero when the list has none.
	NextUpdate time.Time
	Extensions Extensions
	Signature  []byte

	entries []byte
	count   int
	// The limits the list was parsed within, to read the entries again.
	options ParseOptions
}

const maxIssuerNames = 64

// RevokedEntry is one entry of a revocation list.
type RevokedEntry struct {
	SerialNumber   *big.Int
	RevocationDate time.Time
	Extensions     Extensions
	// Issuer is the certificate issuer of an indirect list's entry, which
	// carries on from the last entry that named one (RFC 5280 5.3.3). It is
	// nil while the list's own issuer applies.
	Issuer []GeneralName
}

// Reason returns the reason code of the entry. present is false when there is
// none.
func (e RevokedEntry) Reason() (reason RevocationReason, present bool, err error) {
	return e.Extensions.ReasonCode()
}

// ParseCRL reads one revocation list in DER or BER with the default limits.
func ParseCRL(data []byte) (*CRL, error) { return ParseOptions{}.ParseCRL(data) }

// ParseCRL reads one revocation list in DER or BER. Nothing may follow it. The
// result aliases a copy of data.
func (o ParseOptions) ParseCRL(data []byte) (*CRL, error) {
	const what = "CRL"
	o = o.withDefaults()
	e, err := decodeCRL(data, o.MaxCRLSize)
	if err != nil {
		return nil, err
	}
	tbs, alg, sig, err := signed(e, what)
	if err != nil {
		return nil, err
	}
	c := &CRL{Raw: e.Raw, RawTBS: tbs.Raw, Version: 1, SignatureAlgorithm: alg, Signature: sig, options: o}
	f, err := sequence(tbs, 3, 7, what)
	if err != nil {
		return nil, err
	}
	if f[0].IsUniversal(der.TagInteger) {
		// The version, when present, is v2.
		if v, err := f[0].Int64(); err != nil || v != 1 {
			return nil, malformed("CRL version")
		}
		c.Version, f = 2, f[1:]
	}
	if len(f) < 3 {
		return nil, malformed(what)
	}
	// RFC 5280 5.1.1.2.
	inner, err := ParseAlgorithmIdentifier(f[0])
	if err != nil || !inner.Equal(alg) {
		return nil, malformed("CRL: signature algorithms differ")
	}
	if c.Issuer, err = o.name(f[1]); err != nil {
		return nil, err
	}
	if c.ThisUpdate, err = f[2].Time(); err != nil {
		return nil, malformed("CRL thisUpdate")
	}
	f = f[3:]
	if len(f) > 0 && (f[0].IsUniversal(der.TagUTCTime) || f[0].IsUniversal(der.TagGeneralizedTime)) {
		if c.NextUpdate, err = f[0].Time(); err != nil {
			return nil, malformed("CRL nextUpdate")
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsUniversal(der.TagSequence) {
		c.entries, f = f[0].Content, f[1:]
	}
	if len(f) > 0 && f[0].IsContext(0) {
		if c.Extensions, err = o.wrappedExtensions(f[0]); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) != 0 {
		return nil, malformed(what)
	}
	for _, err := range c.walk(o) {
		if err != nil {
			return nil, err
		}
		c.count++
	}
	return c, nil
}

// decodeCRL is decodeCopy with room for the headers of a long list of
// indefinite length.
func decodeCRL(data []byte, max int) (der.Element, error) {
	if len(data) > max {
		return der.Element{}, errTooLarge
	}
	o := der.Options{MaxDepth: parseOptions.MaxDepth, MaxElements: max}
	e, err := o.Decode(bytes.Clone(data))
	if err != nil {
		return der.Element{}, derError("CRL", err)
	}
	return e, nil
}

// walk reads the entries one at a time.
func (c *CRL) walk(o ParseOptions) iter.Seq2[RevokedEntry, error] {
	return func(yield func(RevokedEntry, error) bool) {
		const what = "CRL entry"
		// An entry of indefinite length may hold as many headers as its octets.
		options := der.Options{MaxDepth: parseOptions.MaxDepth, MaxElements: len(c.entries) + 1}
		var issuer []GeneralName
		for b := c.entries; len(b) > 0; {
			var entry RevokedEntry
			e, rest, err := options.Parse(b)
			if err != nil {
				yield(entry, derError(what, err))
				return
			}
			b = rest
			entry, err = o.revokedEntry(e)
			if err == nil {
				var named []GeneralName
				if named, err = entry.Extensions.CertificateIssuer(); named != nil {
					issuer = named
				}
				// Every lookup compares these, so keep them few.
				if len(named) > maxIssuerNames {
					err = tooMany("certificate issuer names")
				}
				entry.Issuer = issuer
			}
			if !yield(entry, err) || err != nil {
				return
			}
		}
	}
}

func (o ParseOptions) revokedEntry(e der.Element) (RevokedEntry, error) {
	const what = "CRL entry"
	var out RevokedEntry
	f, err := sequence(e, 2, 3, what)
	if err != nil {
		return out, err
	}
	if !f[0].IsUniversal(der.TagInteger) {
		return out, malformed(what)
	}
	if out.SerialNumber, err = f[0].BigInt(); err != nil {
		return out, derError(what, err)
	}
	if out.RevocationDate, err = f[1].Time(); err != nil {
		return out, malformed(what)
	}
	if len(f) == 3 {
		out.Extensions, err = o.extensions(f[2])
	}
	return out, err
}

// PEM returns the list as a PEM block.
func (c *CRL) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: c.Raw})
}

// Len returns the number of entries.
func (c *CRL) Len() int { return c.count }

// Entries returns the entries in the order of the list.
func (c *CRL) Entries() iter.Seq[RevokedEntry] {
	return func(yield func(RevokedEntry) bool) {
		// Parsing has already refused an unreadable entry.
		for e, err := range c.walk(c.options) {
			if err != nil || !yield(e) {
				return
			}
		}
	}
}

// Lookup returns the entry for the certificate with this issuer and serial
// number. It reads the list from the start each time. An entry with the reason
// removeFromCRL, which only a delta list carries, means the certificate is no
// longer revoked. Finding nothing means nothing unless the list is genuine,
// current and in scope for the certificate.
func (c *CRL) Lookup(issuer Name, serial *big.Int) (RevokedEntry, bool) {
	if serial == nil {
		return RevokedEntry{}, false
	}
	for e := range c.Entries() {
		if e.SerialNumber.Cmp(serial) == 0 && c.issuedBy(e, issuer) {
			return e, true
		}
	}
	return RevokedEntry{}, false
}

func (c *CRL) issuedBy(e RevokedEntry, issuer Name) bool {
	if e.Issuer == nil {
		return c.Issuer.Match(issuer)
	}
	for _, g := range e.Issuer {
		if g.Kind == DirectoryName && g.Directory.Match(issuer) {
			return true
		}
	}
	return false
}

// UnknownCritical returns the critical extensions of the list and of its
// entries that this package cannot read. RFC 5280 5.2 and 5.3 forbid using
// such a list to decide a certificate's status.
func (c *CRL) UnknownCritical() []Extension {
	var out []Extension
	add := func(x Extensions) {
		for _, id := range x.UnknownCritical() {
			e, _ := x.Find(id)
			out = append(out, e)
		}
	}
	add(c.Extensions)
	for e := range c.Entries() {
		add(e.Extensions)
		if len(out) >= maxExtensions {
			break
		}
	}
	return out
}
