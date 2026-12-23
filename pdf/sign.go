package pdf

// Making signatures (EN 319 142-1 section 6).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onepdf"
	"recursiveai.org/go/onepdf/sign"
)

// SignOptions shapes a new signature. The zero value, or nil, makes an
// invisible B-B signature in a new field.
//
// The embedded options are those of [ades.CAdESOptions]: the level, the
// Timestamper for levels above B-B, the Validation data for B-LT and above and
// the signed attributes. Detached, ContentType and ValidationAttributes do not
// apply. SigningTime is written as the M entry of the signature dictionary;
// zero means now. The digest and RSASSA-PSS are chosen on the [cms.Signer].
type SignOptions struct {
	ades.CAdESOptions

	// Field names the signature field: an empty one of the file, or a new one.
	// Empty means the first free "Signature1", "Signature2" and so on.
	Field string
	// Reason, Location and ContactInfo are written to the signature
	// dictionary. It does not protect them beyond what the signature does, and
	// a reader shows them as the signer's claims.
	Reason, Location, ContactInfo string
	// Certify makes a certification signature (DocMDP) with permission 1, 2 or
	// 3, which must be the first signature of the document. Zero makes an
	// approval signature.
	Certify int
	// Lock locks form fields against later changes.
	Lock *sign.FieldLock
	// ContentsReserve is the space in octets for the signature, which a later
	// signature time-stamp goes into too. Zero means 12 KiB and the size of
	// the certificates, and 64 KiB more for a signer with a PKIXCertificate.
	ContentsReserve int
	// Rect places a visible signature on page Page, counted from zero.
	// Without it the signature is invisible. A visible signature in a new field
	// shows something the earlier signers of the file did not see: their
	// signatures stay valid only for a verifier that trusts this signer.
	Rect *onepdf.Rect
	Page int
	// Appearance of a visible signature. Nil shows the signer and the time.
	Appearance *sign.Appearance
	// Password of an encrypted file.
	Password string `json:"-"`
}

// String names the type and nothing in it, so that the password is not printed.
func (SignOptions) String() string { return "pdf.SignOptions" }

// GoString is String.
func (o SignOptions) GoString() string { return o.String() }

func (o *SignOptions) reserve(signer cms.Signer) (int, error) {
	if o.ContentsReserve != 0 {
		if o.ContentsReserve < 64 || o.ContentsReserve > 4<<20 {
			return 0, fmt.Errorf("%w: ContentsReserve is 64 octets to 4 MiB", ErrArgument)
		}
		return o.ContentsReserve, nil
	}
	n := 12 << 10
	if signer.PKIXCertificate != nil {
		// Post-quantum signatures are large.
		n += len(signer.PKIXCertificate.Raw) + 64<<10
	}
	if signer.Certificate != nil {
		n += len(signer.Certificate.Raw)
	}
	for _, c := range signer.Chain {
		if c != nil {
			n += len(c.Raw)
		}
	}
	return n, nil
}

// check refuses what cannot be reached before anything is signed.
func (o *SignOptions) check() error {
	switch {
	case o.Level > ades.LevelLTA:
		return fmt.Errorf("%w: unknown level", ErrArgument)
	case o.Certify < 0 || o.Certify > 3:
		return fmt.Errorf("%w: Certify is 1, 2 or 3", ErrArgument)
	case o.Level > ades.LevelB && o.Timestamper == nil:
		return ErrNoTimestamper
	case o.Level > ades.LevelT && (o.Validation == nil || len(o.Validation.Roots) == 0 && len(o.Validation.PKIXRoots) == 0 && o.Validation.TrustedLists == nil):
		return ErrValidationData
	}
	return nil
}

// placed is a file with an empty signature in it.
type placed struct {
	file               []byte
	holeStart, holeEnd int64
	field              string
}

func (p *placed) content() io.Reader {
	return io.MultiReader(bytes.NewReader(p.file[:p.holeStart]), bytes.NewReader(p.file[p.holeEnd:]))
}

// fill writes the signature into the hole from holeStart to holeEnd of file,
// padding the rest with zeros.
func fill(file []byte, holeStart, holeEnd int64, message []byte) error {
	hole := file[holeStart+1 : holeEnd-1]
	if 2*len(message) > len(hole) {
		return fmt.Errorf("%w: %d octets are needed and %d are free", ErrNoRoom, len(message), len(hole)/2)
	}
	const digits = "0123456789ABCDEF"
	for i := range hole {
		hole[i] = '0'
	}
	for i, b := range message {
		hole[2*i], hole[2*i+1] = digits[b>>4], digits[b&15]
	}
	return nil
}

func place(ctx context.Context, file []byte, signer cms.Signer, o *SignOptions) (*placed, error) {
	reserve, err := o.reserve(signer)
	if err != nil {
		return nil, err
	}
	r := &reader{budget: newBudget(ctx, 0), opts: ReadOptions{Password: o.Password}}
	doc, err := r.open(file, true)
	if err != nil {
		return nil, err
	}
	options := []sign.PlaceholderOption{sign.WithPage(o.Page), sign.WithSubFilter(ades.SubFilterCAdES)}
	when := o.SigningTime
	if when.IsZero() {
		when = time.Now()
	}
	options = append(options, sign.WithSigningTime(when))
	if o.Field != "" {
		options = append(options, sign.WithFieldName(o.Field))
	}
	if o.Reason != "" {
		options = append(options, sign.WithReason(o.Reason))
	}
	if o.Location != "" {
		options = append(options, sign.WithLocation(o.Location))
	}
	if o.ContactInfo != "" {
		options = append(options, sign.WithContactInfo(o.ContactInfo))
	}
	if signer.Certificate != nil && signer.Certificate.Subject.CommonName != "" {
		options = append(options, sign.WithSignerName(signer.Certificate.Subject.CommonName))
	}
	if o.Certify != 0 {
		options = append(options, sign.WithCertification(o.Certify))
	}
	if o.Lock != nil {
		options = append(options, sign.WithFieldLock(*o.Lock))
	}
	if o.Rect != nil {
		options = append(options, sign.WithRect(*o.Rect))
	}
	if o.Appearance != nil {
		options = append(options, sign.WithAppearance(*o.Appearance))
	}
	var out bytes.Buffer
	p, err := sign.AddPlaceholderContext(ctx, doc, &out, reserve, options...)
	if err != nil {
		return nil, fromPDF(err)
	}
	return &placed{out.Bytes(), p.HoleStart, p.HoleEnd, p.FieldName}, nil
}

// Sign signs a PDF file and returns the signed file, which is the given one
// with an incremental update appended. Earlier signatures stay as they were.
//
// signer needs a Key and a certificate. Levels above B-B need
// opts.Timestamper, and B-LT and B-LTA also opts.Validation with trust anchors
// and revocation data for the signer and the time-stamping authority. A level
// that cannot be reached is an error, never a lower level. Revocation data that
// has to be fetched after the time-stamp is added by signing at B-T and calling
// [Augment].
//
// ctx is passed to the Timestamper.
func Sign(ctx context.Context, file []byte, signer cms.Signer, opts *SignOptions) (signed []byte, err error) {
	defer guard(&err)
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if err := o.check(); err != nil {
		return nil, err
	}
	p, err := place(ctx, file, signer, &o)
	if err != nil {
		return nil, err
	}
	inner := o.CAdESOptions
	inner.Level, inner.SigningTime = ades.LevelB, time.Time{}
	message, err := ades.SignPAdES(ctx, p.content(), signer, &inner)
	if err != nil {
		return nil, err
	}
	if o.Level > ades.LevelB {
		stamp := o.CAdESOptions
		if o.Level > ades.LevelT {
			// Whether the authority is trusted is judged with the rest of the
			// validation data, which is what a missing path is reported as.
			stamp.Validation = nil
		}
		if message, err = timestamp(ctx, message, &stamp); err != nil {
			return nil, err
		}
	}
	if err := fill(p.file, p.holeStart, p.holeEnd, message); err != nil {
		return nil, err
	}
	if o.Level <= ades.LevelT {
		return p.file, nil
	}
	a := &AugmentOptions{Timestamper: o.Timestamper, TimestampHash: o.TimestampHash, Password: o.Password}
	a.Validation = *o.Validation
	if a.Validation.Policy == nil {
		a.Validation.Policy = o.Policy
	}
	return augment(ctx, p.file, o.Level, a, p.field)
}

// timestamp adds a signature time-stamp to the message.
func timestamp(ctx context.Context, message []byte, o *ades.CAdESOptions) ([]byte, error) {
	out, err := ades.TimestampPAdES(ctx, message, o)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTimestamp, err)
	}
	return out, nil
}

// Prepared is a file awaiting the value of its signature, for signing that
// happens elsewhere or later. It serializes with MarshalBinary and holds no
// key.
type Prepared struct {
	file               []byte // nil after ParsePrepared
	field              string
	holeStart, holeEnd int64
	sum                [32]byte
	digest             [32]byte
	message            *cms.Prepared
}

// Prepare builds the signed file but for the signature value. signer needs a
// certificate and may be without a Key. The level is B-B; higher levels are
// reached afterwards with [Augment].
//
// Keep [Prepared.File], obtain a signature over [Prepared.ToBeSigned] and give
// both to [Prepared.Complete].
func Prepare(ctx context.Context, file []byte, signer cms.Signer, opts *SignOptions) (prepared *Prepared, err error) {
	defer guard(&err)
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if o.Level > ades.LevelB {
		return nil, fmt.Errorf("%w: a signature in two phases starts at B-B", ErrArgument)
	}
	if err := o.check(); err != nil {
		return nil, err
	}
	p, err := place(ctx, file, signer, &o)
	if err != nil {
		return nil, err
	}
	inner := o.CAdESOptions
	inner.SigningTime = time.Time{}
	message, err := ades.PreparePAdES(p.content(), signer, &inner)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, p.content()); err != nil {
		return nil, err
	}
	out := &Prepared{file: p.file, field: p.field, holeStart: p.holeStart, holeEnd: p.holeEnd, sum: sha256.Sum256(p.file), message: message}
	h.Sum(out.digest[:0])
	return out, nil
}

// File returns the prepared file, with room for the signature. It is not kept
// in the serialized state, so it is nil after ParsePrepared.
func (p *Prepared) File() []byte { return bytes.Clone(p.file) }

// Field is the name of the signature field.
func (p *Prepared) Field() string { return p.field }

// Hole returns the offsets of the Contents string in the file.
func (p *Prepared) Hole() (start, end int64) { return p.holeStart, p.holeEnd }

// Digest is the SHA-256 digest of the bytes the signature will cover.
func (p *Prepared) Digest() []byte { return bytes.Clone(p.digest[:]) }

// ToBeSigned returns what the key has to sign.
func (p *Prepared) ToBeSigned() cms.ToBeSigned {
	if p.message != nil {
		if t := p.message.ToBeSigned(); len(t) == 1 {
			return t[0]
		}
	}
	return cms.ToBeSigned{}
}

// Complete puts the signature into the prepared file and returns it. file must
// be the one of [Prepared.File], unchanged, or the error matches
// [ErrSourceChanged]. So does a state whose place for the signature or whose
// digest does not fit that file. A signature that does not verify with the signer's
// certificate is an error matching onecrypto.ErrTampered. signature is as
// [cms.Prepared.Complete] takes it.
func (p *Prepared) Complete(file, signature []byte) (signed []byte, err error) {
	defer guard(&err)
	if p.message == nil {
		return nil, fmt.Errorf("pdf: nothing was prepared: %w", onecrypto.ErrFormat)
	}
	if sha256.Sum256(file) != p.sum || p.holeStart < 0 || p.holeEnd < p.holeStart+2 || p.holeEnd > int64(len(file)) {
		return nil, ErrSourceChanged
	}
	// The state may have been stored where others could write to it: the
	// place must still be empty, and the digest that of the rest of the file.
	hole := file[p.holeStart:p.holeEnd]
	if hole[0] != '<' || hole[len(hole)-1] != '>' || len(bytes.Trim(hole[1:len(hole)-1], "0")) != 0 {
		return nil, ErrSourceChanged
	}
	prepared := &placed{file: file, holeStart: p.holeStart, holeEnd: p.holeEnd}
	sum := sha256.New()
	if _, err := io.Copy(sum, prepared.content()); err != nil {
		return nil, err
	}
	if !bytes.Equal(sum.Sum(nil), p.digest[:]) {
		return nil, ErrSourceChanged
	}
	message, err := p.message.CompleteBytes(nil, [][]byte{signature})
	if err != nil {
		return nil, err
	}
	// And what is signed must be a signature of those very bytes (RFC 5652
	// section 5.4: its message-digest attribute).
	if _, err := cms.VerifyDetached(bytes.NewReader(message), prepared.content(), &cms.VerifyOptions{SignatureOnly: true}); err != nil {
		return nil, fmt.Errorf("%w: the prepared signature is over other bytes: %w", ErrSourceChanged, err)
	}
	out := bytes.Clone(file)
	if err := fill(out, p.holeStart, p.holeEnd, message); err != nil {
		return nil, err
	}
	return out, nil
}

// preparedState is the serialized form of Prepared.
type preparedState struct {
	Version   int    `json:"version"`
	Field     string `json:"field"`
	HoleStart int64  `json:"hole_start"`
	HoleEnd   int64  `json:"hole_end"`
	Sum       []byte `json:"file_sha256"`
	Digest    []byte `json:"signed_sha256"`
	Message   []byte `json:"message"`
}

const maxState = 16 << 20

// MarshalBinary serializes the state, without the file and without a key.
func (p *Prepared) MarshalBinary() ([]byte, error) {
	if p.message == nil {
		return nil, fmt.Errorf("pdf: nothing was prepared: %w", onecrypto.ErrFormat)
	}
	message, err := p.message.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return json.Marshal(preparedState{1, p.field, p.holeStart, p.holeEnd, p.sum[:], p.digest[:], message})
}

// ParsePrepared reads the state that [Prepared.MarshalBinary] wrote. It cannot
// tell who made it: a state from someone else decides what gets signed. limits
// bounds what is read of the message in the state; the zero value means the
// defaults.
func ParsePrepared(data []byte, limits policy.Limits) (p *Prepared, err error) {
	defer guard(&err)
	bad := fmt.Errorf("pdf: not the state of a prepared signature: %w", onecrypto.ErrFormat)
	var s preparedState
	if len(data) > maxState || json.Unmarshal(data, &s) != nil || s.Version != 1 ||
		len(s.Sum) != 32 || len(s.Digest) != 32 || s.HoleStart < 0 || s.HoleEnd < s.HoleStart+2 {
		return nil, bad
	}
	message, err := cms.ParsePrepared(s.Message, limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", bad, err)
	}
	p = &Prepared{field: s.Field, holeStart: s.HoleStart, holeEnd: s.HoleEnd, message: message}
	copy(p.sum[:], s.Sum)
	copy(p.digest[:], s.Digest)
	return p, nil
}
