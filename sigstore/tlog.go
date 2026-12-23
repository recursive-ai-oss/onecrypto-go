package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

const (
	maxCheckpointSize       = 64 << 10
	maxCheckpointSignatures = 32
)

// verify checks a signature of a log with the algorithm the key's KeyDetails
// name.
func (k LogKey) verify(signed, signature []byte, p *policy.Policy, at time.Time) error {
	var key any
	var err error
	switch k.KeyDetails {
	case "PKCS1_RSA_PKCS1V5":
		key, err = x509.ParsePKCS1PublicKey(k.Key)
	default:
		key, err = x509.ParsePKIXPublicKey(k.Key)
	}
	if err != nil {
		return unsupported("log key")
	}
	if !keyFits(key, k.KeyDetails) {
		return unsupported("log key algorithm " + strconv.Quote(clip(k.KeyDetails)))
	}
	if err := p.CheckKey(key, policy.UseVerify, at).Err(); err != nil {
		return err
	}
	bad := errs.New(errs.ErrTampered, "sigstore: the log's signature does not verify")
	digest := sha256.Sum256(signed)
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		h := crypto.SHA256
		if key.Curve == elliptic.P384() {
			h = crypto.SHA384
		} else if key.Curve == elliptic.P521() {
			h = crypto.SHA512
		}
		if !ecdsa.VerifyASN1(key, hashOf(h, signed), signature) {
			return bad
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(key, signed, signature) {
			return bad
		}
	case *rsa.PublicKey:
		if strings.Contains(k.KeyDetails, "PSS") {
			err = rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		} else {
			err = rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature)
		}
		if err != nil {
			return bad
		}
	}
	return nil
}

func clip(s string) string { return s[:min(len(s), 64)] }

// keyFits reports whether the key is what a PublicKeyDetails value names.
func keyFits(key any, details string) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return details == "PKIX_ECDSA_P256_SHA_256"
		case elliptic.P384():
			return details == "PKIX_ECDSA_P384_SHA_384"
		case elliptic.P521():
			return details == "PKIX_ECDSA_P521_SHA_512"
		}
	case ed25519.PublicKey:
		return details == "PKIX_ED25519" || details == "PKIX_ED25519_PH"
	case *rsa.PublicKey:
		switch details {
		case "PKCS1_RSA_PKCS1V5", "PKCS1_RSA_PSS", "PKIX_RSA_PKCS1V5", "PKIX_RSA_PSS":
			return true
		}
		bits := strconv.Itoa(k.N.BitLen())
		return details == "PKIX_RSA_PKCS1V15_"+bits+"_SHA256" || details == "PKIX_RSA_PSS_"+bits+"_SHA256"
	}
	return false
}

// verifyEntryTimestamp checks a signed entry timestamp: the log's signature
// over the canonical JSON (RFC 8785) of the entry, its time and its place.
func verifyEntryTimestamp(e *LogEntry, k LogKey, p *policy.Policy) error {
	at := time.Unix(e.IntegratedTime, 0)
	if e.IntegratedTime == 0 || e.Body == nil {
		return malformed("entry timestamp: no integrated time or body")
	}
	// Base64 and hex need no escaping, and the members are in order.
	signed := fmt.Sprintf(`{"body":"%s","integratedTime":%d,"logID":"%s","logIndex":%d}`,
		base64.StdEncoding.EncodeToString(e.Body), e.IntegratedTime, hex.EncodeToString(e.LogID), e.LogIndex)
	return k.verify([]byte(signed), e.SignedEntryTimestamp, p, at)
}

// merkleRoot computes the root that an audit path leads to (RFC 9162
// 2.1.3.2, the algorithm for RFC 6962 trees).
func merkleRoot(leaf []byte, index, size int64, path [][]byte) ([]byte, error) {
	bad := errs.New(errs.ErrTampered, "sigstore: the inclusion proof does not fit the tree")
	if index < 0 || index >= size {
		return nil, bad
	}
	node := func(prefix byte, parts ...[]byte) []byte {
		h := sha256.New()
		h.Write([]byte{prefix})
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	fn, sn := index, size-1
	r := node(0, leaf)
	for _, p := range path {
		if sn == 0 || len(p) != sha256.Size {
			return nil, bad
		}
		if fn&1 == 1 || fn == sn {
			r = node(1, p, r)
			for fn&1 == 0 && fn != 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = node(1, r, p)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 {
		return nil, bad
	}
	return r, nil
}

// checkpoint is a parsed signed note in the checkpoint format
// (c2sp.org/tlog-checkpoint).
type checkpoint struct {
	text       []byte // what is signed, its final newline included
	size       int64
	root       []byte
	signatures [][]byte // key ID followed by signature
}

func parseCheckpoint(envelope string) (*checkpoint, error) {
	bad := malformed("checkpoint")
	if len(envelope) > maxCheckpointSize {
		return nil, overLimit("checkpoint")
	}
	split := strings.LastIndex(envelope, "\n\n")
	if split < 0 || !strings.HasSuffix(envelope, "\n") {
		return nil, bad
	}
	text, signatures := envelope[:split+1], envelope[split+2:]
	for _, c := range []byte(envelope) {
		if c < 0x20 && c != '\n' {
			return nil, bad
		}
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 {
		return nil, bad
	}
	for _, l := range lines {
		if l == "" {
			return nil, bad
		}
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	root, ok := decodeBase64(lines[2])
	if err != nil || size < 0 || strconv.FormatInt(size, 10) != lines[1] || !ok || len(root) != sha256.Size {
		return nil, bad
	}
	c := &checkpoint{text: []byte(text), size: size, root: root}
	if signatures == "" {
		return nil, bad
	}
	for i, l := range strings.Split(strings.TrimSuffix(signatures, "\n"), "\n") {
		if i >= maxCheckpointSignatures {
			return nil, overLimit("checkpoint signatures")
		}
		rest, ok := strings.CutPrefix(l, "\u2014 ")
		name, encoded, spaced := strings.Cut(rest, " ")
		raw, decoded := decodeBase64(encoded)
		if !ok || !spaced || name == "" || !decoded || len(raw) < 5 {
			return nil, bad
		}
		c.signatures = append(c.signatures, raw)
	}
	return c, nil
}

// verifyInclusion checks that the log signed a tree holding the entry. Other
// signatures on the checkpoint, such as those of witnesses, are ignored.
func verifyInclusion(e *LogEntry, k LogKey, p *policy.Policy, at time.Time) error {
	if e.Body == nil || e.Proof.Checkpoint == "" {
		return malformed("inclusion proof: no body or checkpoint")
	}
	c, err := parseCheckpoint(e.Proof.Checkpoint)
	if err != nil {
		return err
	}
	root, err := merkleRoot(e.Body, e.Proof.LogIndex, e.Proof.TreeSize, e.Proof.Hashes)
	if err != nil {
		return err
	}
	if c.size != e.Proof.TreeSize || !bytes.Equal(root, e.Proof.RootHash) || !bytes.Equal(root, c.root) {
		return errs.New(errs.ErrTampered, "sigstore: the proof, the root hash and the checkpoint disagree")
	}
	hint := k.CheckpointID
	if len(hint) == 0 {
		hint = k.ID
	}
	if len(hint) < 4 {
		return malformed("log ID")
	}
	err = errs.New(errs.ErrTampered, "sigstore: the checkpoint has no signature of the log")
	for _, s := range c.signatures {
		if bytes.Equal(s[:4], hint[:4]) {
			if err = k.verify(c.text, s[4:], p, at); err == nil {
				return nil
			}
		}
	}
	return err
}

// signed is what a log entry must record: the signature, the key that made it
// and the digests of what it covers.
type signed struct {
	signature []byte
	payload   []byte // the DSSE payload, nil for a message signature
	certs     []byte // the DER signing certificate, or nil
	spki      []byte // the DER public key when there is no certificate
	key       any
	digests   map[crypto.Hash][]byte // of the artifact, or of the pre-authentication encoding
}

// isVerifier reports whether a PEM block names the signer.
func (s *signed) isVerifier(encoded []byte) bool {
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return false
	}
	if s.certs != nil {
		return block.Type == "CERTIFICATE" && bytes.Equal(block.Bytes, s.certs)
	}
	return block.Type == "PUBLIC KEY" && s.spki != nil && bytes.Equal(block.Bytes, s.spki)
}

var bodyHashNames = map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}

// checkBody compares a log entry's body with the bundle. A log vouches for its
// own entry only, so without this an entry for something else would do.
func checkBody(e *LogEntry, s *signed, limits policy.Limits) error {
	if e.Body == nil {
		return malformed("log entry: no body")
	}
	doc, err := parseJSON(e.Body, limits, "log entry")
	if err != nil {
		return err
	}
	r := &reader{what: "log entry"}
	top := r.object(doc, "body", "apiVersion", "kind", "spec")
	kind, version := r.needText(top, "kind"), r.needText(top, "apiVersion")
	if r.err != nil {
		return r.err
	}
	if kind != e.Kind || version != e.Version {
		return errs.New(errs.ErrTampered, "sigstore: the log entry is of another type than declared")
	}
	differs := func(what string) error {
		return errs.New(errs.ErrTampered, "sigstore: the log entry records another "+what)
	}
	// hexDigest compares a {algorithm, value} pair with digests.
	hexDigest := func(m map[string]any, digests map[crypto.Hash][]byte) bool {
		d := digests[bodyHashNames[r.text(m, "algorithm")]]
		return d != nil && r.text(m, "value") == hex.EncodeToString(d)
	}
	rawDigest := func(m map[string]any, digests map[crypto.Hash][]byte) bool {
		d := digests[digestNames[r.text(m, "algorithm")]]
		return d != nil && bytes.Equal(r.octets(m, "digest"), d)
	}
	// verifier reads the key of a version 0.0.2 entry.
	verifier := func(m map[string]any) bool {
		v := r.need(m, "verifier", "keyDetails", "x509Certificate", "publicKey")
		if !keyFits(s.key, r.text(v, "keyDetails")) {
			return false
		}
		if c, ok := r.member(v, "x509Certificate", "rawBytes"); ok {
			return s.certs != nil && v["publicKey"] == nil && bytes.Equal(r.octets(c, "rawBytes"), s.certs)
		}
		k := r.need(v, "publicKey", "rawBytes")
		return s.certs == nil && s.spki != nil && bytes.Equal(r.octets(k, "rawBytes"), s.spki)
	}
	payloadDigests := func() map[crypto.Hash][]byte {
		return map[crypto.Hash][]byte{crypto.SHA256: hashOf(crypto.SHA256, s.payload),
			crypto.SHA384: hashOf(crypto.SHA384, s.payload), crypto.SHA512: hashOf(crypto.SHA512, s.payload)}
	}

	var content, signature, key bool
	switch {
	case kind == "hashedrekord" && version == "0.0.1":
		spec := r.need(top, "spec", "data", "signature")
		content = hexDigest(r.need(r.need(spec, "data", "hash"), "hash", "algorithm", "value"), s.digests)
		sig := r.need(spec, "signature", "content", "publicKey")
		signature = bytes.Equal(r.octets(sig, "content"), s.signature)
		key = s.isVerifier(r.octets(r.need(sig, "publicKey", "content"), "content"))
	case kind == "hashedrekord" && version == "0.0.2":
		spec := r.need(r.need(top, "spec", "hashedRekordV002"), "hashedRekordV002", "data", "signature")
		content = rawDigest(r.need(spec, "data", "algorithm", "digest"), s.digests)
		sig := r.need(spec, "signature", "content", "verifier")
		signature = bytes.Equal(r.octets(sig, "content"), s.signature)
		key = verifier(sig)
	case kind == "dsse" && s.payload != nil && (version == "0.0.1" || version == "0.0.2"):
		spec := r.need(top, "spec", "envelopeHash", "payloadHash", "signatures", "dsseV002")
		old := version == "0.0.1"
		if !old {
			spec = r.need(spec, "dsseV002", "payloadHash", "signatures")
		}
		// envelopeHash is over the JSON the client submitted, which the bundle
		// does not keep; the payload and the signature are compared instead.
		var sigs []any
		if sigs = r.list(spec, "signatures", 1); len(sigs) != 1 {
			return differs("number of signatures")
		}
		if old {
			content = hexDigest(r.need(spec, "payloadHash", "algorithm", "value"), payloadDigests())
			sig := r.object(sigs[0], "signatures", "signature", "verifier")
			signature = bytes.Equal(r.octets(sig, "signature"), s.signature)
			key = s.isVerifier(r.octets(sig, "verifier"))
		} else {
			content = rawDigest(r.need(spec, "payloadHash", "algorithm", "digest"), payloadDigests())
			sig := r.object(sigs[0], "signatures", "content", "verifier")
			signature = bytes.Equal(r.octets(sig, "content"), s.signature)
			key = verifier(sig)
		}
	case kind == "intoto" && version == "0.0.2" && s.payload != nil:
		spec := r.need(r.need(top, "spec", "content"), "content", "envelope", "hash", "payloadHash")
		content = hexDigest(r.need(spec, "payloadHash", "algorithm", "value"), payloadDigests())
		envelope := r.need(spec, "envelope", "payload", "payloadType", "signatures")
		sigs := r.list(envelope, "signatures", 1)
		if len(sigs) != 1 {
			return differs("number of signatures")
		}
		sig := r.object(sigs[0], "signatures", "sig", "publicKey", "keyid")
		// This type encodes the signature in base64 twice.
		inner, ok := decodeBase64(string(r.octets(sig, "sig")))
		signature = ok && bytes.Equal(inner, s.signature)
		key = s.isVerifier(r.octets(sig, "publicKey"))
	default:
		return unsupported("log entry type " + strconv.Quote(clip(kind)+" "+clip(version)) + " for this bundle")
	}
	switch {
	case r.err != nil:
		return r.err
	case !content:
		return differs("content")
	case !signature:
		return differs("signature")
	case !key:
		return differs("key")
	}
	return nil
}
