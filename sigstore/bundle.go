package sigstore

import "recursiveai.org/go/onecrypto/policy"

// Limits on the parts of one bundle.
const (
	maxBundleCertificates = 16
	maxLogEntries         = 32
	maxTimestamps         = 32
	maxProofHashes        = 64 // more than a tree of 2^63 leaves needs
)

// Bundle is a Sigstore bundle: a signature with the material to verify it.
// Exactly one of Message and Envelope is set. Parsing checks structure only;
// nothing in a Bundle is to be believed before Verify succeeds.
type Bundle struct {
	// MediaType is the declared media type, of versions 0.1 to 0.3.
	MediaType string
	// Certificates holds the DER certificates of the signer, the signing
	// certificate first. It is empty when the bundle names a bare key.
	Certificates [][]byte
	// PublicKeyHint names the key of a bundle without certificates, in a form
	// agreed between signer and verifier. HasPublicKey tells an empty hint
	// from none.
	PublicKeyHint string
	HasPublicKey  bool
	// Timestamps holds the RFC 3161 responses over the signature.
	Timestamps [][]byte
	// LogEntries are the transparency log entries.
	LogEntries []LogEntry
	// Message is the signature over an artifact.
	Message *MessageSignature
	// Envelope is a signed DSSE envelope, as used for attestations.
	Envelope *Envelope
}

// MessageSignature is a signature over an artifact kept outside the bundle.
type MessageSignature struct {
	// DigestAlgorithm, such as "SHA2_256", and Digest describe the artifact.
	// Both are empty when the bundle has no digest.
	DigestAlgorithm string
	Digest          []byte
	Signature       []byte
}

// Envelope is a DSSE envelope with its one signature.
type Envelope struct {
	PayloadType string
	Payload     []byte
	Signature   []byte
	KeyID       string
}

// LogEntry is a transparency log entry.
type LogEntry struct {
	// LogIndex is the entry's index in the log as a whole.
	LogIndex int64
	// LogID identifies the log in the trusted root.
	LogID []byte
	// Kind and Version name the type of Body.
	Kind, Version string
	// IntegratedTime is in Unix seconds, zero when the log gives none. It is a
	// bare claim unless SignedEntryTimestamp verifies.
	IntegratedTime int64
	// SignedEntryTimestamp is the log's promise of inclusion, nil when absent.
	SignedEntryTimestamp []byte
	// Proof is the inclusion proof, nil when absent.
	Proof *InclusionProof
	// Body is the entry as the log holds it, nil when absent.
	Body []byte
}

// InclusionProof is an RFC 6962 audit path with the checkpoint it leads to.
type InclusionProof struct {
	// LogIndex is the index in the tree the proof is about, which for a
	// sharded log differs from LogEntry.LogIndex.
	LogIndex, TreeSize int64
	RootHash           []byte
	Hashes             [][]byte
	// Checkpoint is the signed note of the log.
	Checkpoint string
}

var bundleMediaTypes = []string{
	"application/vnd.dev.sigstore.bundle+json;version=0.1",
	"application/vnd.dev.sigstore.bundle+json;version=0.2",
	"application/vnd.dev.sigstore.bundle+json;version=0.3",
	"application/vnd.dev.sigstore.bundle.v0.3+json",
}

// ParseBundle reads a bundle in its JSON form. It refuses repeated and unknown
// members. The zero Limits reads documents of up to 32 MiB; MaxContentSize,
// MaxDepth, MaxElements and MaxCertificates change the bounds.
func ParseBundle(data []byte, limits policy.Limits) (*Bundle, error) {
	doc, err := parseJSON(data, limits, "bundle")
	if err != nil {
		return nil, err
	}
	certificates := maxBundleCertificates
	if n := limits.MaxCertificates; n > 0 && n < certificates {
		certificates = n
	}
	r := &reader{what: "bundle"}
	top := r.object(doc, "bundle", "mediaType", "verificationMaterial", "messageSignature", "dsseEnvelope")
	b := &Bundle{MediaType: r.needText(top, "mediaType")}
	if r.err == nil && !contains(bundleMediaTypes, b.MediaType) {
		return nil, unsupported("bundle media type")
	}

	material := r.need(top, "verificationMaterial", "publicKey", "x509CertificateChain", "certificate",
		"tlogEntries", "timestampVerificationData")
	forms := 0
	if key, ok := r.member(material, "publicKey", "hint"); ok {
		forms++
		b.HasPublicKey, b.PublicKeyHint = true, r.text(key, "hint")
	}
	if c, ok := r.member(material, "certificate", "rawBytes"); ok {
		forms++
		b.Certificates = [][]byte{r.needOctets(c, "rawBytes")}
	}
	if chain, ok := r.member(material, "x509CertificateChain", "certificates"); ok {
		forms++
		for _, v := range r.list(chain, "certificates", certificates) {
			b.Certificates = append(b.Certificates, r.needOctets(r.object(v, "certificates", "rawBytes"), "rawBytes"))
		}
		if len(b.Certificates) == 0 {
			r.fail("the certificate chain is empty")
		}
	}
	if forms != 1 {
		r.fail("verificationMaterial has not exactly one key or certificate")
	}
	stamps, _ := r.member(material, "timestampVerificationData", "rfc3161Timestamps")
	for _, v := range r.list(stamps, "rfc3161Timestamps", maxTimestamps) {
		s := r.object(v, "rfc3161Timestamps", "signedTimestamp")
		b.Timestamps = append(b.Timestamps, r.needOctets(s, "signedTimestamp"))
	}
	for _, v := range r.list(material, "tlogEntries", maxLogEntries) {
		b.LogEntries = append(b.LogEntries, r.logEntry(v))
	}

	message, hasMessage := r.member(top, "messageSignature", "messageDigest", "signature")
	envelope, hasEnvelope := r.member(top, "dsseEnvelope", "payload", "payloadType", "signatures")
	switch {
	case hasMessage == hasEnvelope:
		r.fail("not exactly one of messageSignature and dsseEnvelope")
	case hasMessage:
		m := &MessageSignature{Signature: r.needOctets(message, "signature")}
		if d, ok := r.member(message, "messageDigest", "algorithm", "digest"); ok {
			m.DigestAlgorithm, m.Digest = r.needText(d, "algorithm"), r.needOctets(d, "digest")
		}
		b.Message = m
	default:
		e := &Envelope{PayloadType: r.needText(envelope, "payloadType"), Payload: r.octets(envelope, "payload")}
		// The bundle format allows one signature, so that the log entry and the
		// verification material are about it.
		signatures := r.list(envelope, "signatures", 1)
		if len(signatures) != 1 {
			r.fail("the envelope has not exactly one signature")
		} else {
			s := r.object(signatures[0], "signatures", "sig", "keyid")
			e.Signature, e.KeyID = r.needOctets(s, "sig"), r.text(s, "keyid")
		}
		if b.HasPublicKey && e.KeyID != b.PublicKeyHint {
			r.fail("the envelope's key hint is not that of the verification material")
		}
		b.Envelope = e
	}
	if r.err != nil {
		return nil, r.err
	}
	return b, nil
}

func (r *reader) logEntry(v any) LogEntry {
	m := r.object(v, "tlogEntries", "logIndex", "logId", "kindVersion", "integratedTime",
		"inclusionPromise", "inclusionProof", "canonicalizedBody")
	kind := r.need(m, "kindVersion", "kind", "version")
	e := LogEntry{
		LogIndex:       r.count(m, "logIndex"),
		LogID:          r.needOctets(r.need(m, "logId", "keyId"), "keyId"),
		Kind:           r.needText(kind, "kind"),
		Version:        r.needText(kind, "version"),
		IntegratedTime: r.count(m, "integratedTime"),
	}
	if p, ok := r.member(m, "inclusionPromise", "signedEntryTimestamp"); ok {
		e.SignedEntryTimestamp = r.needOctets(p, "signedEntryTimestamp")
	}
	if p, ok := r.member(m, "inclusionProof", "logIndex", "rootHash", "treeSize", "hashes", "checkpoint"); ok {
		proof := &InclusionProof{
			LogIndex: r.count(p, "logIndex"),
			TreeSize: r.count(p, "treeSize"),
			RootHash: r.needOctets(p, "rootHash"),
		}
		for _, h := range r.list(p, "hashes", maxProofHashes) {
			s, _ := h.(string)
			raw, ok := decodeBase64(s)
			if !ok || len(raw) == 0 {
				r.fail("hashes holds something other than base64")
			}
			proof.Hashes = append(proof.Hashes, raw)
		}
		if c, ok := r.member(p, "checkpoint", "envelope"); ok {
			proof.Checkpoint = r.needText(c, "envelope")
		}
		e.Proof = proof
	}
	if m["canonicalizedBody"] != nil {
		e.Body = r.needOctets(m, "canonicalizedBody")
	}
	return e
}
