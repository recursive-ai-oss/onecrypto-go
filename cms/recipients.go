package cms

import (
	"encoding/asn1"
	"math/big"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// RecipientType is the kind of a RecipientInfo (RFC 5652 6.2).
type RecipientType uint8

// The kinds of recipient.
const (
	RecipientOther RecipientType = iota
	RecipientKeyTransport
	RecipientKeyAgreement
	RecipientKEK
	RecipientPassword
	RecipientKEM
)

// RecipientID names one recipient: by issuer and serial number, by subject key
// identifier, or by the identifier of a key-encryption key.
type RecipientID struct {
	Issuer       *pkix.Name
	SerialNumber *big.Int
	SubjectKeyID []byte
	KeyID        []byte
}

// RecipientInfo is one entry of the recipient list of a parsed message.
type RecipientInfo struct {
	Type    RecipientType
	Version int
	// IDs and EncryptedKeys run in parallel. Only a key agreement entry can
	// have more than one. A password entry has one key and no ID.
	IDs                    []RecipientID
	EncryptedKeys          [][]byte
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	// Raw is the whole RecipientInfo.
	Raw []byte

	// Key agreement: the originator's ephemeral key, nil when the originator is
	// named by certificate instead, and the user keying material.
	originator      *pkix.AlgorithmIdentifier
	originatorPoint []byte
	ukm             []byte
	// KEM: the rest of a KEMRecipientInfo, whose ukm is above.
	kem *kemEntry
	// Password: the key derivation, nil when absent.
	derivation *pkix.AlgorithmIdentifier
}

// EnvelopedData is a parsed EnvelopedData (RFC 5652 6.1).
type EnvelopedData struct {
	Version                    int
	OriginatorCertificates     []*pkix.Certificate
	CRLs                       [][]byte
	Recipients                 []*RecipientInfo
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	// EncryptedContent is nil when the content is detached.
	EncryptedContent      []byte
	UnprotectedAttributes []Attribute
}

// AuthEnvelopedData is a parsed AuthEnvelopedData (RFC 5083 2.1).
type AuthEnvelopedData struct {
	Version                    int
	OriginatorCertificates     []*pkix.Certificate
	CRLs                       [][]byte
	Recipients                 []*RecipientInfo
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           []byte
	AuthAttributes             []Attribute
	MAC                        []byte
	UnauthAttributes           []Attribute
}

func versionOf(e der.Element, what string) (int, error) {
	if !e.IsUniversal(der.TagInteger) {
		return 0, malformed(what + " version")
	}
	v, err := e.Int64()
	if err != nil || v < 0 || v > 5 {
		return 0, malformed(what + " version")
	}
	return int(v), nil
}

// elements returns the elements of a constructed element of the class and tag,
// which must number between min and max.
func elements(e der.Element, class der.Class, tag uint32, min, max int, what string) ([]der.Element, error) {
	if !e.Is(class, tag) || !e.Constructed {
		return nil, malformed(what)
	}
	f, err := members(e, max, what)
	if err != nil {
		return nil, err
	}
	if len(f) < min {
		return nil, malformed(what)
	}
	return f, nil
}

func universalSequence(e der.Element, min, max int, what string) ([]der.Element, error) {
	return elements(e, der.ClassUniversal, der.TagSequence, min, max, what)
}

func octetsOf(e der.Element, what string) ([]byte, error) {
	if !e.IsUniversal(der.TagOctetString) {
		return nil, malformed(what)
	}
	return e.OctetString()
}

// issuerAndSerial or an implicitly tagged subject key identifier.
func recipientID(e der.Element) (RecipientID, error) {
	var id RecipientID
	switch {
	case e.IsUniversal(der.TagSequence):
		f, err := universalSequence(e, 2, 2, "recipient identifier")
		if err != nil {
			return id, err
		}
		name, err := pkix.ParseName(f[0].Raw)
		if err != nil {
			return id, err
		}
		id.Issuer = &name
		if !f[1].IsUniversal(der.TagInteger) {
			return id, malformed("recipient identifier")
		}
		id.SerialNumber, err = f[1].BigInt()
		return id, err
	case e.IsContext(0):
		v, err := e.OctetString()
		id.SubjectKeyID = v
		return id, err
	}
	return id, malformed("recipient identifier")
}

// recipientParser reads the RecipientInfos of one message, counting what they
// hold against the limit.
type recipientParser struct {
	limits policy.Limits
	keys   int
}

func (p *recipientParser) set(e der.Element) ([]*RecipientInfo, error) {
	// RFC 5652 6.1: RecipientInfos ::= SET SIZE (1..MAX).
	if !e.IsUniversal(der.TagSet) || !e.Constructed {
		return nil, malformed("recipient infos")
	}
	items, err := counted(e, p.limits.MaxRecipients, "recipient")
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, malformed("recipient infos: empty")
	}
	out := make([]*RecipientInfo, 0, len(items))
	for _, it := range items {
		ri, err := p.one(it)
		if err != nil {
			return nil, err
		}
		if p.keys += max(len(ri.EncryptedKeys), 1); p.keys > p.limits.MaxRecipients {
			return nil, limited("recipient count")
		}
		out = append(out, ri)
	}
	return out, nil
}

func (p *recipientParser) one(e der.Element) (*RecipientInfo, error) {
	ri := &RecipientInfo{Raw: e.Raw}
	var err error
	switch {
	case e.IsUniversal(der.TagSequence):
		return ri, ri.keyTransport(e)
	case e.IsContext(1):
		return ri, ri.keyAgreement(e, p.limits)
	case e.IsContext(2):
		f, err := elements(e, der.ClassContext, 2, 4, 4, "KEK recipient")
		if err != nil {
			return nil, err
		}
		ri.Type = RecipientKEK
		if ri.Version, err = versionOf(f[0], "KEK recipient"); err != nil {
			return nil, err
		}
		kekID, err := universalSequence(f[1], 1, 3, "key identifier")
		if err != nil {
			return nil, err
		}
		id, err := octetsOf(kekID[0], "key identifier")
		if err != nil {
			return nil, err
		}
		ri.IDs = []RecipientID{{KeyID: id}}
		return ri, ri.encrypted(f[2], f[3])
	case e.IsContext(3):
		f, err := elements(e, der.ClassContext, 3, 3, 4, "password recipient")
		if err != nil {
			return nil, err
		}
		ri.Type = RecipientPassword
		if ri.Version, err = versionOf(f[0], "password recipient"); err != nil {
			return nil, err
		}
		if len(f) == 4 {
			// keyDerivationAlgorithm [0] IMPLICIT AlgorithmIdentifier.
			if !f[1].IsContext(0) {
				return nil, malformed("password recipient")
			}
			a, err := implicitAlgorithm(f[1])
			if err != nil {
				return nil, err
			}
			ri.derivation = &a
		}
		return ri, ri.encrypted(f[len(f)-2], f[len(f)-1])
	case e.IsContext(4):
		f, err := elements(e, der.ClassContext, 4, 2, 2, "recipient")
		if err != nil {
			return nil, err
		}
		if !f[0].IsUniversal(der.TagOID) {
			return nil, malformed("recipient")
		}
		t, err := f[0].OID()
		if err == nil && t.Equal(oidORIKEM) {
			ri.Type = RecipientKEM
			err = ri.keyEncapsulation(f[1])
		}
		return ri, err
	}
	if err == nil {
		err = malformed("recipient")
	}
	return nil, err
}

func (ri *RecipientInfo) encrypted(algorithm, key der.Element) (err error) {
	if ri.KeyEncryptionAlgorithm, err = pkix.ParseAlgorithmIdentifier(algorithm); err != nil {
		return err
	}
	k, err := octetsOf(key, "encrypted key")
	ri.EncryptedKeys = [][]byte{k}
	return err
}

func (ri *RecipientInfo) keyTransport(e der.Element) error {
	f, err := universalSequence(e, 4, 4, "key transport recipient")
	if err != nil {
		return err
	}
	ri.Type = RecipientKeyTransport
	if ri.Version, err = versionOf(f[0], "key transport recipient"); err != nil {
		return err
	}
	id, err := recipientID(f[1])
	if err != nil {
		return err
	}
	ri.IDs = []RecipientID{id}
	return ri.encrypted(f[2], f[3])
}

func (ri *RecipientInfo) keyAgreement(e der.Element, l policy.Limits) error {
	const what = "key agreement recipient"
	f, err := elements(e, der.ClassContext, 1, 4, 5, what)
	if err != nil {
		return err
	}
	ri.Type = RecipientKeyAgreement
	if ri.Version, err = versionOf(f[0], what); err != nil {
		return err
	}
	o, err := elements(f[1], der.ClassContext, 0, 1, 1, "originator")
	if err != nil {
		return err
	}
	if o[0].IsContext(1) {
		// originatorKey [1] IMPLICIT OriginatorPublicKey (RFC 5652 6.2.2).
		k, err := elements(o[0], der.ClassContext, 1, 2, 2, "originator key")
		if err != nil {
			return err
		}
		a, err := pkix.ParseAlgorithmIdentifier(k[0])
		if err != nil {
			return err
		}
		if !k[1].IsUniversal(der.TagBitString) {
			return malformed("originator key")
		}
		point, unused, err := k[1].BitString()
		if err != nil || unused != 0 {
			return malformed("originator key")
		}
		ri.originator, ri.originatorPoint = &a, point
	}
	i := 2
	if f[i].IsContext(1) {
		u, err := f[i].Explicit()
		if err != nil {
			return err
		}
		if ri.ukm, err = octetsOf(u, "user keying material"); err != nil {
			return err
		}
		if ri.ukm == nil {
			ri.ukm = []byte{}
		}
		i++
	}
	if len(f) != i+2 {
		return malformed(what)
	}
	if ri.KeyEncryptionAlgorithm, err = pkix.ParseAlgorithmIdentifier(f[i]); err != nil {
		return err
	}
	if !f[i+1].IsUniversal(der.TagSequence) || !f[i+1].Constructed {
		return malformed("recipient encrypted keys")
	}
	entries, err := counted(f[i+1], l.MaxRecipients, "recipient")
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return malformed("recipient encrypted keys")
	}
	for _, entry := range entries {
		g, err := universalSequence(entry, 2, 2, "recipient encrypted key")
		if err != nil {
			return err
		}
		var id RecipientID
		if g[0].IsContext(0) {
			// rKeyId [0] IMPLICIT RecipientKeyIdentifier.
			r, err := elements(g[0], der.ClassContext, 0, 1, 3, "recipient key identifier")
			if err != nil {
				return err
			}
			if id.SubjectKeyID, err = octetsOf(r[0], "recipient key identifier"); err != nil {
				return err
			}
		} else if id, err = recipientID(g[0]); err != nil {
			return err
		}
		k, err := octetsOf(g[1], "encrypted key")
		if err != nil {
			return err
		}
		ri.IDs = append(ri.IDs, id)
		ri.EncryptedKeys = append(ri.EncryptedKeys, k)
	}
	return nil
}

// originatorInfo reads OriginatorInfo [0] IMPLICIT (RFC 5652 6.1).
func originatorInfo(e der.Element, l policy.Limits) (certs []*pkix.Certificate, crls [][]byte, err error) {
	f, err := elements(e, der.ClassContext, 0, 0, 2, "originator info")
	if err != nil {
		return nil, nil, err
	}
	var sd SignedData
	for _, it := range f {
		switch {
		case it.IsContext(0):
			err = sd.setCertificates(it, l)
		case it.IsContext(1):
			err = sd.setCRLs(it, l)
		default:
			err = malformed("originator info")
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return sd.Certificates, sd.CRLs, nil
}
