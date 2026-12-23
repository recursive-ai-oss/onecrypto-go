package cmp

import (
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
)

// The body types (RFC 9810 5.1.2) the package uses.
const (
	BodyIR       = 0
	BodyIP       = 1
	BodyCR       = 2
	BodyCP       = 3
	BodyP10CR    = 4
	BodyKUR      = 7
	BodyKUP      = 8
	BodyRR       = 11
	BodyRP       = 12
	BodyPKIConf  = 19
	BodyError    = 23
	BodyCertConf = 24
	BodyPollReq  = 25
	BodyPollRep  = 26
)

// Message is a PKIMessage as received (RFC 9810 5.1). Parsing checks nothing
// but the structure.
type Message struct {
	Version           int
	Sender, Recipient pkix.GeneralName
	// ProtectionAlgorithm is nil when the message names none.
	ProtectionAlgorithm *pkix.AlgorithmIdentifier
	SenderKID           []byte
	RecipientKID        []byte
	TransactionID       []byte
	SenderNonce         []byte
	RecipientNonce      []byte
	ImplicitConfirm     bool
	// BodyType is the tag of the body and Body the encoding inside it.
	BodyType int
	Body     []byte
	// Protection is nil when the message is not protected.
	Protection        []byte
	ExtraCertificates []*pkix.Certificate

	header, body []byte
}

const (
	maxMessage      = 1 << 20
	maxElements     = 1 << 16
	maxCertificates = 100
	maxList         = 1000
)

var derOptions = der.Options{MaxElements: maxElements}

func malformed(what string) error { return enroll.Malformed("cmp: malformed " + what) }

// sequence returns the members of a SEQUENCE.
func sequence(e der.Element, max int, what string) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed(what)
	}
	f, err := e.ChildrenMax(max)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// explicit returns what an explicit context tag holds.
func explicit(e der.Element, what string) (der.Element, error) {
	if e.Class != der.ClassContext {
		return der.Element{}, malformed(what)
	}
	in, err := e.Explicit()
	if err != nil {
		return der.Element{}, malformed(what)
	}
	return in, nil
}

// protected is the ProtectedPart over which protection is computed (RFC 9810
// 5.1.3), built from the received octets.
func protected(header, body []byte) ([]byte, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(header)
		b.Raw(body)
	})
	return b.Bytes()
}

// Parse reads one PKIMessage of at most 1 MiB. The result aliases data.
func Parse(data []byte) (*Message, error) {
	if len(data) > maxMessage {
		return nil, enroll.Limit("cmp: message too large")
	}
	top, err := derOptions.Decode(data)
	if err != nil {
		return nil, err
	}
	f, err := sequence(top, 4, "message")
	if err != nil || len(f) < 2 {
		return nil, malformed("message")
	}
	m := &Message{header: f[0].Raw, body: f[1].Raw}
	if err := m.parseHeader(f[0]); err != nil {
		return nil, err
	}
	if f[1].Class != der.ClassContext || f[1].Tag > 26 {
		return nil, malformed("body")
	}
	body, err := explicit(f[1], "body")
	if err != nil {
		return nil, err
	}
	m.BodyType, m.Body = int(f[1].Tag), body.Raw
	next := uint32(0)
	for _, x := range f[2:] {
		if x.Class != der.ClassContext || x.Tag > 1 || x.Tag < next {
			return nil, malformed("message")
		}
		next = x.Tag + 1
		in, err := explicit(x, "message")
		if err != nil {
			return nil, err
		}
		if x.Tag == 0 {
			bits, unused, err := in.BitString()
			if err != nil || unused != 0 || !in.IsUniversal(der.TagBitString) {
				return nil, malformed("protection")
			}
			m.Protection = bits
			continue
		}
		certs, err := sequence(in, maxCertificates+1, "extraCerts")
		if err != nil {
			return nil, err
		}
		if m.ExtraCertificates, err = certificates(certs); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func certificates(list []der.Element) ([]*pkix.Certificate, error) {
	if len(list) > maxCertificates {
		return nil, enroll.Limit("cmp: too many certificates")
	}
	out := make([]*pkix.Certificate, 0, len(list))
	for _, e := range list {
		c, err := pkix.ParseCertificate(e.Raw, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (m *Message) parseHeader(e der.Element) error {
	f, err := sequence(e, 12, "header")
	if err != nil || len(f) < 3 {
		return malformed("header")
	}
	v, err := f[0].Int64()
	if err != nil || !f[0].IsUniversal(der.TagInteger) || v < 1 || v > 3 {
		return malformed("version")
	}
	m.Version = int(v)
	if m.Sender, err = pkix.ParseGeneralName(f[1].Raw); err != nil {
		return err
	}
	if m.Recipient, err = pkix.ParseGeneralName(f[2].Raw); err != nil {
		return err
	}
	next := uint32(0)
	for _, x := range f[3:] {
		if x.Class != der.ClassContext || x.Tag > 8 || x.Tag < next {
			return malformed("header")
		}
		next = x.Tag + 1
		in, err := explicit(x, "header")
		if err != nil {
			return err
		}
		var target *[]byte
		switch x.Tag {
		case 0:
			if _, err := in.Time(); err != nil {
				return malformed("message time")
			}
		case 1:
			a, err := pkix.ParseAlgorithmIdentifier(in)
			if err != nil {
				return err
			}
			m.ProtectionAlgorithm = &a
		case 2:
			target = &m.SenderKID
		case 3:
			target = &m.RecipientKID
		case 4:
			target = &m.TransactionID
		case 5:
			target = &m.SenderNonce
		case 6:
			target = &m.RecipientNonce
		case 8:
			items, err := sequence(in, 32, "generalInfo")
			if err != nil {
				return err
			}
			for _, item := range items {
				kv, err := sequence(item, 2, "generalInfo")
				if err != nil || len(kv) == 0 {
					return malformed("generalInfo")
				}
				id, err := kv[0].OID()
				if err != nil {
					return malformed("generalInfo")
				}
				m.ImplicitConfirm = m.ImplicitConfirm || id.Equal(oidImplicitConfirm)
			}
		}
		if target != nil {
			if !in.IsUniversal(der.TagOctetString) {
				return malformed("header")
			}
			s, err := in.OctetString()
			if err != nil {
				return malformed("header")
			}
			*target = s
		}
	}
	return nil
}

// statusInfo is a PKIStatusInfo (RFC 9810 5.2.3) as a StatusError.
func statusInfo(e der.Element) (*StatusError, error) {
	f, err := sequence(e, 3, "status")
	if err != nil || len(f) == 0 {
		return nil, malformed("status")
	}
	v, err := f[0].Int64()
	if err != nil || v < 0 || v > int64(KeyUpdateWarning) {
		return nil, malformed("status")
	}
	s := &StatusError{Status: Status(v)}
	for _, x := range f[1:] {
		switch {
		case x.IsUniversal(der.TagSequence):
			texts, err := sequence(x, 32, "status text")
			if err != nil {
				return nil, err
			}
			for _, t := range texts {
				text, err := t.Text()
				if err != nil {
					return nil, malformed("status text")
				}
				s.Text = append(s.Text, enroll.Text(text))
			}
		case x.IsUniversal(der.TagBitString):
			bits, _, err := x.BitString()
			if err != nil {
				return nil, malformed("failInfo")
			}
			for i, name := range failureNames {
				if i/8 < len(bits) && bits[i/8]&(0x80>>(i%8)) != 0 {
					s.Failures = append(s.Failures, name)
				}
			}
		default:
			return nil, malformed("status")
		}
	}
	return s, nil
}

// errorBody reads ErrorMsgContent (RFC 9810 5.3.21).
func errorBody(body []byte) (*StatusError, error) {
	e, err := derOptions.Decode(body)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 3, "error message")
	if err != nil || len(f) == 0 {
		return nil, malformed("error message")
	}
	return statusInfo(f[0])
}

type certResponse struct {
	id          int64
	status      *StatusError
	certificate []byte
}

// certRep reads CertRepMessage (RFC 9810 5.3.4).
func certRep(body []byte) (*certResponse, []*pkix.Certificate, error) {
	e, err := derOptions.Decode(body)
	if err != nil {
		return nil, nil, err
	}
	f, err := sequence(e, 2, "certificate response")
	if err != nil || len(f) == 0 {
		return nil, nil, malformed("certificate response")
	}
	var ca []*pkix.Certificate
	if len(f) == 2 {
		in, err := explicit(f[0], "caPubs")
		if err != nil || f[0].Tag != 1 {
			return nil, nil, malformed("caPubs")
		}
		list, err := sequence(in, maxCertificates+1, "caPubs")
		if err != nil {
			return nil, nil, err
		}
		if ca, err = certificates(list); err != nil {
			return nil, nil, err
		}
	}
	responses, err := sequence(f[len(f)-1], 1, "certificate response")
	if err != nil || len(responses) != 1 {
		return nil, nil, malformed("certificate response: not one answer to one request")
	}
	r, err := sequence(responses[0], 4, "certificate response")
	if err != nil || len(r) < 2 {
		return nil, nil, malformed("certificate response")
	}
	out := &certResponse{}
	if out.id, err = r[0].Int64(); err != nil {
		return nil, nil, malformed("certReqId")
	}
	if out.status, err = statusInfo(r[1]); err != nil {
		return nil, nil, err
	}
	if len(r) > 2 && r[2].IsUniversal(der.TagSequence) {
		pair, err := sequence(r[2], 3, "certified key pair")
		if err != nil || len(pair) == 0 {
			return nil, nil, malformed("certified key pair")
		}
		if !pair[0].IsContext(0) {
			return nil, nil, enroll.Unsupported("cmp: an encrypted certificate is not supported")
		}
		c, err := explicit(pair[0], "certificate")
		if err != nil {
			return nil, nil, err
		}
		out.certificate = c.Raw
	}
	return out, ca, nil
}

// pollRep reads PollRepContent (RFC 9810 5.3.22).
func pollRep(body []byte) (time.Duration, error) {
	e, err := derOptions.Decode(body)
	if err != nil {
		return 0, err
	}
	list, err := sequence(e, maxList, "poll response")
	if err != nil || len(list) == 0 {
		return 0, malformed("poll response")
	}
	f, err := sequence(list[0], 3, "poll response")
	if err != nil || len(f) < 2 {
		return 0, malformed("poll response")
	}
	after, err := f[1].Int64()
	if err != nil || after < 0 {
		return 0, malformed("checkAfter")
	}
	return time.Duration(min(after, 86400)) * time.Second, nil
}

// revRep reads RevRepContent (RFC 9810 5.3.10).
func revRep(body []byte) (*StatusError, error) {
	e, err := derOptions.Decode(body)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 3, "revocation response")
	if err != nil || len(f) == 0 {
		return nil, malformed("revocation response")
	}
	list, err := sequence(f[0], 1, "revocation response")
	if err != nil || len(list) != 1 {
		return nil, malformed("revocation response")
	}
	return statusInfo(list[0])
}
