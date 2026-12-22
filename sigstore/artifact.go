package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"io"
	"math"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// Artifact is the thing a bundle is said to sign. Make one with ArtifactBytes,
// ArtifactReader or ArtifactDigest; the zero value is no artifact.
type Artifact struct {
	data   []byte
	reader io.Reader
	hash   crypto.Hash
	digest []byte
	kind   int
}

const (
	artifactBytes = iota + 1
	artifactReader
	artifactDigest
)

// ArtifactBytes is an artifact held in memory.
func ArtifactBytes(data []byte) Artifact { return Artifact{kind: artifactBytes, data: data} }

// ArtifactReader is an artifact read once, to its end, in constant memory. An
// Ed25519 message signature covers the artifact itself, so under such a key it
// is held in memory, up to Policy.Limits.MaxContentSize.
func ArtifactReader(r io.Reader) Artifact { return Artifact{kind: artifactReader, reader: r} }

// ArtifactDigest is an artifact known by its SHA-256, SHA-384 or SHA-512
// digest. It does not serve where the signature needs another hash or the
// artifact itself.
func ArtifactDigest(h crypto.Hash, digest []byte) Artifact {
	return Artifact{kind: artifactDigest, hash: h, digest: digest}
}

var artifactHashes = []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}

// content is what was learned of an artifact: its digests, and the octets
// themselves when held.
type content struct {
	data    []byte
	held    bool
	digests map[crypto.Hash][]byte
}

func (a Artifact) read(hold bool, limits policy.Limits) (content, error) {
	c := content{digests: map[crypto.Hash][]byte{}}
	switch a.kind {
	case artifactBytes:
		c.data, c.held = a.data, true
		for _, h := range artifactHashes {
			c.digests[h] = hashOf(h, a.data)
		}
	case artifactReader:
		if a.reader == nil {
			return c, errs.New(errs.ErrFormat, "sigstore: no artifact")
		}
		hashes := []hash.Hash{sha256.New(), sha512.New384(), sha512.New()}
		w := io.MultiWriter(hashes[0], hashes[1], hashes[2])
		var held bytes.Buffer
		src := a.reader
		limit := limits.WithDefaults().MaxContentSize
		// A limit of MaxInt64 could not be exceeded by one octet.
		limit = min(limit, math.MaxInt64-1)
		if hold {
			w = io.MultiWriter(w, &held)
			src = io.LimitReader(src, limit+1)
		}
		n, err := io.Copy(w, src)
		if err != nil {
			return c, err
		}
		if hold {
			if n > limit {
				return c, overLimit("artifact held in memory")
			}
			c.data, c.held = held.Bytes(), true
		}
		for i, h := range artifactHashes {
			c.digests[h] = hashes[i].Sum(nil)
		}
	case artifactDigest:
		if !supportedDigest(a.hash) || len(a.digest) != a.hash.Size() {
			return c, errs.New(errs.ErrFormat, "sigstore: not a SHA-256, SHA-384 or SHA-512 digest")
		}
		c.digests[a.hash] = a.digest
	default:
		return c, errs.New(errs.ErrFormat, "sigstore: no artifact")
	}
	return c, nil
}

func supportedDigest(h crypto.Hash) bool {
	return h == crypto.SHA256 || h == crypto.SHA384 || h == crypto.SHA512
}

func hashOf(h crypto.Hash, data []byte) []byte {
	w := h.New()
	w.Write(data)
	return w.Sum(nil)
}

// digestNames are the HashAlgorithm values of the bundle format.
var digestNames = map[string]crypto.Hash{"SHA2_256": crypto.SHA256, "SHA2_384": crypto.SHA384, "SHA2_512": crypto.SHA512}

// verifyWith checks a signature with a signing key. The hash follows from the
// key, as the Sigstore algorithm registry pairs them, and not from anything the
// bundle says; the one choice it makes is between Ed25519 and Ed25519ph, which
// no signature satisfies both of.
func verifyWith(key crypto.PublicKey, c content, signature []byte, declared string) error {
	bad := errs.New(errs.ErrTampered, "sigstore: the signature does not verify")
	digest := func(h crypto.Hash) ([]byte, error) {
		if d := c.digests[h]; d != nil {
			return d, nil
		}
		return nil, errs.New(errs.ErrUnsupported, "sigstore: this signature needs a digest or the artifact that was not given")
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		var h crypto.Hash
		switch k.Curve {
		case elliptic.P256():
			h = crypto.SHA256
		case elliptic.P384():
			h = crypto.SHA384
		case elliptic.P521():
			h = crypto.SHA512
		default:
			return unsupported("curve of the signing key")
		}
		d, err := digest(h)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(k, d, signature) {
			return bad
		}
	case *rsa.PublicKey:
		d, err := digest(crypto.SHA256)
		if err != nil {
			return err
		}
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, d, signature) != nil &&
			rsa.VerifyPSS(k, crypto.SHA256, d, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) != nil {
			return bad
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return unsupported("signing key")
		}
		if declared == "SHA2_512" {
			d, err := digest(crypto.SHA512)
			if err != nil {
				return err
			}
			if ed25519.VerifyWithOptions(k, d, signature, &ed25519.Options{Hash: crypto.SHA512}) == nil {
				return nil
			}
		}
		if !c.held {
			return errs.New(errs.ErrUnsupported, "sigstore: an Ed25519 signature needs the artifact itself")
		}
		if !ed25519.Verify(k, c.data, signature) {
			return bad
		}
	default:
		return unsupported("type of signing key")
	}
	return nil
}

// preAuthentication is the DSSE encoding the envelope's signature covers.
func preAuthentication(e *Envelope) []byte {
	out := []byte("DSSEv1 " + strconv.Itoa(len(e.PayloadType)) + " " + e.PayloadType + " " +
		strconv.Itoa(len(e.Payload)) + " ")
	return append(out, e.Payload...)
}

const inTotoPayload = "application/vnd.in-toto+json"

// envelopeNames checks that the signed envelope is about the artifact. Without
// this, a genuine attestation by the right signer would verify with any file.
// An in-toto statement must list the artifact among its subjects; any other
// payload must be the artifact. It returns the predicateType of a statement.
func envelopeNames(e *Envelope, c content, limits policy.Limits) (string, error) {
	mismatch := errs.New(errs.ErrTampered, "sigstore: the signed envelope is not about this artifact")
	if e.PayloadType != inTotoPayload {
		if d := c.digests[crypto.SHA256]; d != nil && bytes.Equal(d, hashOf(crypto.SHA256, e.Payload)) {
			return "", nil
		}
		for _, h := range artifactHashes[1:] {
			if d := c.digests[h]; d != nil && bytes.Equal(d, hashOf(h, e.Payload)) {
				return "", nil
			}
		}
		return "", mismatch
	}
	doc, err := parseJSON(e.Payload, limits, "in-toto statement")
	if err != nil {
		return "", err
	}
	// The predicate and future members are the statement's own business; only
	// the type and the subjects are read.
	statement, _ := doc.(map[string]any)
	if t, _ := statement["_type"].(string); t != "https://in-toto.io/Statement/v1" && t != "https://in-toto.io/Statement/v0.1" {
		return "", unsupported("in-toto statement type")
	}
	predicate, _ := statement["predicateType"].(string)
	subjects, _ := statement["subject"].([]any)
	for _, s := range subjects {
		subject, _ := s.(map[string]any)
		digests, _ := subject["digest"].(map[string]any)
		matched, differs := false, false
		for name, h := range map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512} {
			claimed, present := digests[name]
			if !present || c.digests[h] == nil {
				continue
			}
			if text, _ := claimed.(string); text == hex.EncodeToString(c.digests[h]) {
				matched = true
			} else {
				differs = true
			}
		}
		if matched && !differs {
			return predicate, nil
		}
	}
	return predicate, mismatch
}
