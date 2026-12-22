package pkix

import (
	"bytes"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// PrepareMessage chooses how key signs message, a DER SEQUENCE such as the
// signed part of an OCSP message, and returns the state to sign it from. The
// hash, the key and the options are judged as for a certificate. Finish with
// [Prepared.CompleteMessage].
func PrepareMessage(message []byte, key PublicKeyInfo, opts *SignatureOptions) (*Prepared, error) {
	e, err := decode(message, "message to sign")
	if err != nil {
		return nil, err
	}
	if len(message) == 0 || !e.Constructed {
		return nil, malformed("message to sign")
	}
	pub, err := key.publicKey()
	if err != nil {
		return nil, err
	}
	s, algorithm, err := chooseScheme(key, pub, opts.value())
	if err != nil {
		return nil, err
	}
	return &Prepared{kind: preparedMessage, algorithm: algorithm, key: key, tbs: e.Raw, scheme: s}, nil
}

// CompleteMessage checks the signature over the prepared message under the
// prepared key and returns the algorithm to write beside it.
func (p *Prepared) CompleteMessage(signature []byte) (AlgorithmIdentifier, error) {
	if p == nil || p.kind != preparedMessage {
		return AlgorithmIdentifier{}, errs.New(errs.ErrFormat, "pkix: the prepared state is for another structure")
	}
	if _, err := p.key.Verify(p.algorithm, p.tbs, signature, nil); err != nil {
		return AlgorithmIdentifier{}, err
	}
	return p.algorithm, nil
}

// AlgorithmDER returns the encoding of the AlgorithmIdentifier the prepared
// signature will stand beside.
func (p *Prepared) AlgorithmDER() ([]byte, error) {
	return encode("algorithm identifier", func(b *der.Builder) error {
		writeAlgorithm(b, p.algorithm)
		return nil
	})
}

// AlgorithmParameters returns the encoding of the parameters of the
// AlgorithmIdentifier, nil if it has none.
func (p *Prepared) AlgorithmParameters() ([]byte, error) {
	return bytes.Clone(p.algorithm.Parameters), nil
}
