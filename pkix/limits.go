package pkix

import (
	"bytes"
	"encoding/pem"
	"errors"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// ParseOptions bounds what the Parse functions accept. A nil pointer to it, and
// each zero field, mean the default given beside the field.
type ParseOptions struct {
	// MaxSize is the largest certificate, request, attribute certificate or
	// OCSP message in octets. Default 1 MiB.
	MaxSize int
	// MaxCRLSize is the largest revocation list in octets. Default 256 MiB.
	MaxCRLSize int
	// MaxExtensions is the most extensions in one list. Default 256.
	MaxExtensions int
	// MaxNameElements is the most relative names in a name, and the most
	// attributes in all of them together. Default 256.
	MaxNameElements int
	// MaxNameLength is the largest encoded name in octets. Default 64 KiB.
	MaxNameLength int
	// MaxListEntries is the most entries of a list, such as the requests or
	// responses of an OCSP message. It does not bound the entries of a
	// revocation list, which MaxCRLSize does. Default 10000.
	MaxListEntries int
	// MaxCertificates is the most certificates inside one OCSP message.
	// Default 64.
	MaxCertificates int
	// KeepDuplicateExtensions keeps a second instance of an extension, which
	// RFC 5280 4.2 forbids, instead of refusing the structure. It is for
	// inspecting broken data; [Extensions.Duplicates] lists what was kept.
	// Never make a trust decision on a structure read this way without
	// refusing duplicates yourself.
	KeepDuplicateExtensions bool
}

func optionsOf(opts *ParseOptions) ParseOptions {
	if opts == nil {
		return ParseOptions{}
	}
	return *opts
}

func (o ParseOptions) withDefaults() ParseOptions {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.MaxSize, maxCertificateSize)
	def(&o.MaxCRLSize, 256<<20)
	def(&o.MaxExtensions, maxExtensions)
	def(&o.MaxNameElements, maxNameElements)
	def(&o.MaxNameLength, 64<<10)
	def(&o.MaxListEntries, maxListEntries)
	def(&o.MaxCertificates, 64)
	return o
}

const maxListEntries = 10000

var errTooLarge = errs.New(errs.ErrLimit, "pkix: structure too large")

func tooMany(what string) error { return errs.New(errs.ErrLimit, "pkix: too many "+what) }

// fields returns the elements inside a constructed element, at most max of
// them. Unlike der.Element.Children it stops at the bound before it has built
// the whole list.
func fields(e der.Element, max int, what string) ([]der.Element, error) {
	// Gather them on the stack and allocate the result once, at its size.
	var room [12]der.Element
	f, err := appendFields(room[:0], e, max, what)
	if err != nil || len(f) == 0 {
		return nil, err
	}
	out := make([]der.Element, len(f))
	copy(out, f)
	return out, nil
}

// appendFields is fields into out, which is empty. A caller that keeps none of
// the result gives it an array of its own and allocates nothing.
func appendFields(out []der.Element, e der.Element, max int, what string) ([]der.Element, error) {
	if !e.Constructed {
		return nil, malformed(what)
	}
	// The header walk of an indefinite length is bounded by the octets there
	// are, so that a long list in BER can be read.
	options := der.Options{MaxDepth: parseOptions.MaxDepth, MaxElements: len(e.Content) + 1}
	for b := e.Content; len(b) > 0; {
		c, rest, err := options.Parse(b)
		if err != nil {
			return nil, derError(what, err)
		}
		if len(out) >= max {
			return nil, tooMany("elements in " + what)
		}
		out, b = append(out, c), rest
	}
	return out, nil
}

// items is fields of a SEQUENCE OF, where more than max elements is a limit.
func items(e der.Element, max int, what string) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed(what)
	}
	return fields(e, max, what)
}

// sequence is fields of an element that must be a SEQUENCE of min to max
// elements, a fixed structure.
func sequence(e der.Element, min, max int, what string) ([]der.Element, error) {
	var room [12]der.Element
	f, err := sequenceIn(room[:0], e, min, max, what)
	if err != nil {
		return nil, err
	}
	out := make([]der.Element, len(f))
	copy(out, f)
	return out, nil
}

// sequenceIn is sequence into out, as appendFields is fields.
func sequenceIn(out []der.Element, e der.Element, min, max int, what string) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed(what)
	}
	f, err := appendFields(out, e, max, what)
	if errors.Is(err, errs.ErrLimit) && max < 16 {
		// A fixed structure with extra fields is malformed, not large.
		return nil, malformed(what)
	}
	if err != nil {
		return nil, err
	}
	if len(f) < min {
		return nil, malformed(what)
	}
	return f, nil
}

func derError(what string, err error) error {
	category := errs.ErrFormat
	if errors.Is(err, errs.ErrLimit) {
		category = errs.ErrLimit
	}
	return errs.Wrap(category, "pkix: malformed "+what, err)
}

// decode reads data holding exactly one element.
func decode(data []byte, what string) (der.Element, error) {
	e, err := parseOptions.Decode(data)
	if err != nil {
		return der.Element{}, derError(what, err)
	}
	return e, nil
}

// decodeCopy checks the size and reads a private copy of data.
func decodeCopy(data []byte, max int, what string) (der.Element, error) {
	if len(data) > max {
		return der.Element{}, errTooLarge
	}
	return decode(slices.Clone(data), what)
}

// signed splits the outer SEQUENCE of a signed structure.
func signed(e der.Element, what string) (tbs der.Element, alg AlgorithmIdentifier, sig []byte, err error) {
	var room [3]der.Element
	f, err := sequenceIn(room[:0], e, 3, 3, what)
	if err != nil {
		return
	}
	if !f[0].IsUniversal(der.TagSequence) {
		err = malformed(what)
		return
	}
	if alg, err = ParseAlgorithmIdentifier(f[1]); err != nil {
		return
	}
	sig, err = signatureBits(f[2], what)
	return f[0], alg, sig, err
}

func signatureBits(e der.Element, what string) ([]byte, error) {
	if !e.IsUniversal(der.TagBitString) {
		return nil, malformed(what + ": signature")
	}
	bits, unused, err := e.BitString()
	if err != nil || unused != 0 {
		return nil, malformed(what + ": signature")
	}
	return bits, nil
}

// derElement writes the header of a primitive element in its distinguished
// form. Constructed elements are returned as they are.
func derElement(raw []byte) []byte {
	e, err := parseOptions.Decode(raw)
	if err != nil || e.Constructed {
		return raw
	}
	return append(der.AppendHeader(nil, e.Class, e.Tag, false, len(e.Content)), e.Content...)
}

func isDER(data []byte) bool {
	_, err := der.Options{DER: true, MaxDepth: parseOptions.MaxDepth, MaxElements: maxListEntries}.Decode(data)
	return err == nil
}

// FromPEMOrDER returns the octets of data: unchanged when it does not look like
// PEM, and otherwise the content of its single PEM block, which must have one
// of the labels. Nothing but white space may surround the block.
func FromPEMOrDER(data []byte, labels ...string) ([]byte, error) {
	text := bytes.TrimSpace(data)
	if !bytes.HasPrefix(text, []byte("-----BEGIN ")) {
		return data, nil
	}
	block, rest := pem.Decode(text)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 || !slices.Contains(labels, block.Type) {
		return nil, malformed("PEM block")
	}
	return block.Bytes, nil
}
