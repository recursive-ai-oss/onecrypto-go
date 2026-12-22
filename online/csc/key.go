package csc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/pkix"
)

const (
	oidRSA   = "1.2.840.113549.1.1.1"
	oidPSS   = "1.2.840.113549.1.1.10"
	oidECKey = "1.2.840.10045.2.1"
)

type algorithm struct {
	hash             crypto.Hash
	hashOID, rsa, ec string
}

var algorithms = []algorithm{
	{crypto.SHA256, "2.16.840.1.101.3.4.2.1", "1.2.840.113549.1.1.11", "1.2.840.10045.4.3.2"},
	{crypto.SHA384, "2.16.840.1.101.3.4.2.2", "1.2.840.113549.1.1.12", "1.2.840.10045.4.3.3"},
	{crypto.SHA512, "2.16.840.1.101.3.4.2.3", "1.2.840.113549.1.1.13", "1.2.840.10045.4.3.4"},
}

// KeyOptions says how signatures are authorised. Set the one the credential's
// AuthMode asks for.
type KeyOptions struct {
	// AuthData answers an explicit authorisation: the PIN, the one-time
	// password. It is called for each authorisation.
	AuthData func(ctx context.Context, c *Credential) ([]AuthValue, error)
	// CredentialToken returns the access token of an OAuth authorisation of the
	// credential, made for these digests.
	CredentialToken func(ctx context.Context, c *Credential, digests [][]byte, hashOID string) (string, error)
}

// Key is a key held by a signing service: a crypto.Signer of RSA (PKCS #1 v1.5
// and PSS) or ECDSA, with SHA-256, SHA-384 or SHA-512.
type Key struct {
	client     *Client
	ctx        context.Context
	opts       KeyOptions
	credential *Credential
	public     crypto.PublicKey
}

// Key opens a credential for signing. ctx applies to everything done with the
// key.
func (c *Client) Key(ctx context.Context, id string, opts KeyOptions) (*Key, error) {
	cred, err := c.Credential(ctx, id)
	if err != nil {
		return nil, err
	}
	if !cred.Enabled || len(cred.Certificates) == 0 {
		return nil, fail(Unusable)
	}
	var pub crypto.PublicKey
	if x, err := x509.ParseCertificate(cred.Certificates[0]); err == nil {
		pub = x.PublicKey
	} else if own, err := pkix.ParseCertificate(cred.Certificates[0]); err == nil {
		// Brainpool curves, which crypto/x509 does not read.
		pub, err = own.PublicKey.Key()
		if err != nil {
			return nil, &Error{Reason: Unusable, Err: err}
		}
	} else {
		return nil, &Error{Reason: Malformed, Err: err}
	}
	if k, ok := pub.(*rsa.PublicKey); ok && k.N.BitLen() < 1024 {
		return nil, fail(Unusable)
	}
	if _, ok := pub.(*rsa.PublicKey); !ok && sigcheck.OrderSize(pub) == 0 {
		return nil, fail(Unusable)
	}
	return &Key{client: c, ctx: ctx, opts: opts, credential: cred, public: pub}, nil
}

// Public returns the public key of the credential's certificate.
func (k *Key) Public() crypto.PublicKey { return k.public }

// Credential returns what the service said of the credential.
func (k *Key) Credential() *Credential { return k.credential }

// choose picks the signature algorithm to ask for.
func (k *Key) choose(opts crypto.SignerOpts) (hashOID, signAlgo, params string, ok bool) {
	if opts == nil {
		return
	}
	i := slices.IndexFunc(algorithms, func(a algorithm) bool { return a.hash == opts.HashFunc() })
	if i < 0 {
		return
	}
	a := algorithms[i]
	offered := func(oids ...string) string {
		for _, o := range oids {
			if slices.Contains(k.credential.Algorithms, o) {
				return o
			}
		}
		return ""
	}
	if _, isRSA := k.public.(*rsa.PublicKey); !isRSA {
		signAlgo = offered(a.ec, oidECKey)
		return a.hashOID, signAlgo, "", signAlgo != ""
	}
	pss, isPSS := opts.(*rsa.PSSOptions)
	if !isPSS {
		signAlgo = offered(a.rsa, oidRSA)
		return a.hashOID, signAlgo, "", signAlgo != ""
	}
	switch pss.SaltLength {
	case rsa.PSSSaltLengthAuto, rsa.PSSSaltLengthEqualsHash, a.hash.Size():
	default:
		return
	}
	signAlgo = offered(oidPSS)
	if signAlgo == "" {
		return a.hashOID, "", "", false
	}
	// The AlgorithmIdentifier's parameters, as pkix writes them for this hash.
	params, ok = pssParameters(k.public, a.hash)
	return a.hashOID, signAlgo, params, ok
}

func pssParameters(pub crypto.PublicKey, h crypto.Hash) (string, bool) {
	info, err := pkix.NewPublicKeyInfo(pub)
	if err != nil {
		return "", false
	}
	p, err := pkix.PrepareMessage([]byte{0x30, 0}, info, &pkix.SignatureOptions{Hash: h, PSS: true})
	if err != nil {
		return "", false
	}
	params, err := p.AlgorithmParameters()
	if err != nil {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(params), true
}

// Supports reports whether the credential can sign with opts.
func (k *Key) Supports(opts crypto.SignerOpts) bool {
	_, _, _, ok := k.choose(opts)
	return ok
}

// Sign signs digest, the hash opts names, and returns the signature as a key in
// memory would: ECDSA in DER. random is not used.
func (k *Key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	out, err := k.SignDigests([][]byte{digest}, opts)
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

// SignDigests signs several digests, with one authorisation for as many as the
// credential allows. Either all are signed and verified, or none is returned.
func (k *Key) SignDigests(digests [][]byte, opts crypto.SignerOpts) ([][]byte, error) {
	hashOID, signAlgo, params, ok := k.choose(opts)
	if !ok {
		return nil, fail(Algorithm)
	}
	if len(digests) == 0 || len(digests) > maxSignatures {
		return nil, fail(Argument)
	}
	for _, d := range digests {
		if len(d) != opts.HashFunc().Size() {
			return nil, fail(Argument)
		}
	}
	var out [][]byte
	for batch := range slices.Chunk(digests, max(1, k.credential.Multisign)) {
		sigs, err := k.sign(batch, hashOID, signAlgo, params, opts)
		if err != nil {
			return nil, err
		}
		out = append(out, sigs...)
	}
	return out, nil
}

func (k *Key) sign(digests [][]byte, hashOID, signAlgo, params string, opts crypto.SignerOpts) ([][]byte, error) {
	var sad string
	var err error
	if k.credential.AuthMode == "oauth2code" {
		if k.opts.CredentialToken == nil {
			return nil, fail(Unauthorized)
		}
		if sad, err = k.opts.CredentialToken(k.ctx, k.credential, digests, hashOID); err != nil {
			return nil, &Error{Reason: Unauthorized, Err: err}
		}
	} else {
		if k.opts.AuthData == nil {
			return nil, fail(Unauthorized)
		}
		auth, err := k.opts.AuthData(k.ctx, k.credential)
		if err != nil {
			return nil, &Error{Reason: Unauthorized, Err: err}
		}
		if sad, err = k.client.Authorize(k.ctx, k.credential.ID, digests, hashOID, auth); err != nil {
			return nil, err
		}
	}
	in := map[string]any{"credentialID": k.credential.ID, "SAD": sad, "hashes": encodeAll(digests),
		"hashAlgorithmOID": hashOID, "signAlgo": signAlgo}
	if params != "" {
		in["signAlgoParams"] = params
	}
	var reply struct {
		Signatures []string `json:"signatures"`
	}
	if _, err := k.client.call(k.ctx, "signatures/signHash", true, in, &reply); err != nil {
		return nil, err
	}
	if len(reply.Signatures) != len(digests) {
		return nil, fail(Malformed)
	}
	out := make([][]byte, len(digests))
	for i, s := range reply.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fail(Malformed)
		}
		if !sigcheck.Verify(k.public, digests[i], sig, opts) {
			// Some services answer ECDSA with r and s of fixed length.
			n := sigcheck.OrderSize(k.public)
			if n == 0 || len(sig) != 2*n {
				return nil, fail(BadSignature)
			}
			if sig = sigcheck.DER(sig[:n], sig[n:]); !sigcheck.Verify(k.public, digests[i], sig, opts) {
				return nil, fail(BadSignature)
			}
		}
		out[i] = sig
	}
	return out, nil
}
