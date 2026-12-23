package xmss

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/hbsstate"
	"recursiveai.org/go/onecrypto/internal/merkle"
	"recursiveai.org/go/onecrypto/lms"
)

// signer is the common part of the two private key types.
type signer struct {
	mu                               sync.Mutex
	p                                *params
	secretSeed, prfKey, seed, public []byte
	trees                            []*merkle.Tree // by layer, following the leaf in use
	number                           []uint64       // which tree of its layer each one is
	state                            *hbsstate.Reserver

	// h and keyGen, the input of PRF_keygen, are used with mu held.
	h      *hasher
	keyGen [3*maxN + 32]byte
}

// initHashing sets h and keyGen from the parameters and the two seeds.
func (k *signer) initHashing() {
	p := k.p
	k.h = newHasher(p, k.seed)
	k.keyGen[p.pad-1] = domainKeyGen
	copy(k.keyGen[p.pad:], k.secretSeed)
	copy(k.keyGen[p.pad+p.n:], k.seed)
}

// secret writes to dst the start of chain i of a one-time key:
// PRF_keygen(S_XMSS, SEED || ADRS), SP 800-208 section 6.2.
func (k *signer) secret(dst []byte, a *address) {
	prefix := k.p.pad + 2*k.p.n
	in := k.keyGen[:prefix+len(a)]
	copy(in[prefix:], a[:])
	k.h.sum(dst, in)
}

func (k *signer) leaf(layer int, tree uint64, leaf uint32) []byte {
	n := k.p.n
	for i := range k.p.chains() {
		a := otsChain(layer, tree, leaf, i)
		end := k.h.ends[i*n : (i+1)*n]
		k.secret(end, &a)
		k.h.chain(end, end, 0, 15, &a)
	}
	return bytes.Clone(k.h.ltree(layer, tree, leaf))
}

func (k *signer) newTree(layer int, tree uint64) *merkle.Tree {
	return merkle.New(k.p.height(),
		func(leaf uint32) []byte { return k.leaf(layer, tree, leaf) },
		func(height int, index uint32, left, right []byte) []byte {
			parent := make([]byte, k.p.n)
			k.h.node(parent, layer, tree, height, index, left, right)
			return parent
		})
}

func newSigner(oid uint32, mt bool, secretSeed, prfKey, publicSeed []byte, store lms.Store) (*signer, error) {
	p, err := paramsOf(oid, mt)
	if err != nil {
		return nil, err
	}
	if len(secretSeed) != p.n || len(prfKey) != p.n || len(publicSeed) != p.n {
		return nil, errs.New(errs.ErrFormat, "xmss: the seeds and the PRF key are as long as the hash")
	}
	if store == nil {
		return nil, errs.Wrap(lms.ErrState, "xmss: no state store", nil)
	}
	k := &signer{
		p:          p,
		secretSeed: bytes.Clone(secretSeed),
		prfKey:     bytes.Clone(prfKey),
		seed:       bytes.Clone(publicSeed),
		trees:      make([]*merkle.Tree, p.d),
		number:     make([]uint64, p.d),
	}
	k.initHashing()
	k.trees[p.d-1] = k.newTree(p.d-1, 0)
	k.public = append(binary.BigEndian.AppendUint32(nil, p.oid), k.trees[p.d-1].Root()...)
	k.public = append(k.public, k.seed...)
	kind := "XMSS"
	if mt {
		kind = "XMSS^MT"
	}
	owner := sha256.Sum256(append([]byte("onecrypto "+kind+" state"), k.public...))
	k.state = hbsstate.New(store, owner, 1<<p.h)
	return k, nil
}

// sign reserves a leaf and signs with it (Algorithms 12 and 16).
func (k *signer) sign(message []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	index, err := k.state.Take()
	if err != nil {
		return nil, err
	}
	p := k.p
	var word [32]byte
	binary.BigEndian.PutUint64(word[24:], index)
	r := p.hash(domainPRF, k.prfKey, word[:])

	out := make([]byte, 0, p.sigSize())
	out = append(out, binary.BigEndian.AppendUint64(nil, index)[8-p.indexSize():]...)
	out = append(out, r...)
	root := k.public[4 : 4+p.n]
	msg := p.messageHash(r, root, index, message)
	tree := index
	for layer := range p.d {
		leaf := uint32(tree & (1<<p.height() - 1))
		tree >>= p.height()
		if k.trees[layer] == nil || k.number[layer] != tree {
			k.trees[layer], k.number[layer] = k.newTree(layer, tree), tree
		}
		// There is no randomizer here: a tree root is signed the same way
		// every time.
		var d [maxDigits]uint8
		for i, digit := range digits(&d, msg) {
			a := otsChain(layer, tree, leaf, i)
			out = append(out, make([]byte, p.n)...)
			value := out[len(out)-p.n:]
			k.secret(value, &a)
			k.h.chain(value, value, 0, int(digit), &a)
		}
		out = k.trees[layer].AppendPath(out, leaf)
		msg = k.trees[layer].Root()
	}
	return out, nil
}

func (k *signer) remaining() (uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.state.Remaining()
}

func (k *signer) setReservation(n int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.state.Batch = uint64(max(n, 1))
}

// The export format: magic, the parameter set code, the three n-byte values and
// the first unreserved leaf.
const (
	magicXMSS = "XMSK1"
	magicMT   = "XMTK1"
)

func (k *signer) export(magic string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	next, err := k.state.Unreserved()
	if err != nil {
		return nil, err
	}
	b := binary.BigEndian.AppendUint32([]byte(magic), k.p.oid)
	b = append(append(append(b, k.secretSeed...), k.prfKey...), k.seed...)
	return binary.BigEndian.AppendUint64(b, next), nil
}

type exported struct {
	oid                      uint32
	secretSeed, prfKey, seed []byte
	next                     uint64
}

func parseExport(data []byte, magic string) (*exported, error) {
	bad := errs.New(errs.ErrFormat, "xmss: not an exported private key of this type")
	if len(data) < len(magic)+4 || string(data[:len(magic)]) != magic {
		return nil, bad
	}
	e := &exported{oid: binary.BigEndian.Uint32(data[len(magic):])}
	p, err := paramsOf(e.oid, magic == magicMT)
	if err != nil {
		return nil, err
	}
	data = data[len(magic)+4:]
	n := p.n
	if len(data) != 3*n+8 {
		return nil, bad
	}
	e.secretSeed, e.prfKey, e.seed = data[:n], data[n:2*n], data[2*n:3*n]
	e.next = binary.BigEndian.Uint64(data[3*n:])
	return e, nil
}

func importSigner(data []byte, store lms.Store, magic string) (*signer, error) {
	e, err := parseExport(data, magic)
	if err != nil {
		return nil, err
	}
	k, err := newSigner(e.oid, magic == magicMT, e.secretSeed, e.prfKey, e.seed, store)
	if err != nil {
		return nil, err
	}
	if err := k.state.Skip(e.next); err != nil {
		return nil, err
	}
	return k, nil
}

// generate returns the three secrets of a new key.
func generate(random io.Reader, oid uint32, mt bool) (secretSeed, prfKey, seed []byte, err error) {
	p, err := paramsOf(oid, mt)
	if err != nil {
		return nil, nil, nil, err
	}
	if random == nil {
		random = rand.Reader
	}
	b := make([]byte, 3*p.n)
	if _, err := io.ReadFull(random, b); err != nil {
		return nil, nil, nil, err
	}
	return b[:p.n], b[p.n : 2*p.n], b[2*p.n:], nil
}

// PrivateKey is an XMSS private key bound to an [lms.Store]. It implements
// [crypto.Signer] and is safe for concurrent use.
//
// Every signature uses up one of 2^h leaves, recorded in the store before the
// signature is computed; a crash or an error afterwards loses the leaf and
// never repeats it. Signers that share one store may hold the same key. Signers
// with different stores must not: a second key made from the same seeds or the
// same exported bytes with another store reuses leaves and breaks the key. Do
// not copy a key to another machine, and do not restore a store from a backup.
//
// Making a key computes its whole tree: about a second at height 10, a minute
// at height 16 and many minutes at height 20.
type PrivateKey struct{ k *signer }

// NewPrivateKey builds a key from its private seed, the key of the randomizer
// PRF and the public seed, each as long as the hash. All three must be
// uniformly random and unique to this key. Private keys are derived as NIST SP
// 800-208 section 6.2 says, for every parameter set.
//
// The caller must pass the store that already holds this key's state, if it has
// ever signed; see [PrivateKey].
func NewPrivateKey(set ParameterSet, secretSeed, prfKey, publicSeed []byte, store lms.Store) (*PrivateKey, error) {
	k, err := newSigner(uint32(set), false, secretSeed, prfKey, publicSeed, store)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{k}, nil
}

// GenerateKey makes a new key from random, or from crypto/rand if random is
// nil (a reader is meant for tests). store must be new.
func GenerateKey(random io.Reader, set ParameterSet, store lms.Store) (*PrivateKey, error) {
	a, b, c, err := generate(random, uint32(set), false)
	if err != nil {
		return nil, err
	}
	return NewPrivateKey(set, a, b, c, store)
}

// ImportPrivateKey loads the output of [PrivateKey.Export] and moves store up
// to the leaf recorded in it. The bytes must come from a trusted source: they
// name the tree height, and so the time this takes.
//
// An export does not know what was signed after it was made. Only the store
// that the key has been using does, so importing into any other store is safe
// only if the exporting key never signs again after the export.
func ImportPrivateKey(data []byte, store lms.Store) (*PrivateKey, error) {
	k, err := importSigner(data, store, magicXMSS)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{k}, nil
}

// PublicKey returns the public key.
func (priv *PrivateKey) PublicKey() PublicKey { return bytes.Clone(priv.k.public) }

// Public returns the [PublicKey], as [crypto.Signer] requires.
func (priv *PrivateKey) Public() crypto.PublicKey { return priv.PublicKey() }

// Sign signs message itself, so opts must be nil or crypto.Hash(0). Signatures
// are determined by the key, the leaf and the message; random is not used.
//
// It returns [lms.ErrExhausted] when no leaf is left and [lms.ErrState] when
// the store cannot reserve one; no signature is returned in either case.
func (priv *PrivateKey) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := checkOptions(opts); err != nil {
		return nil, err
	}
	return priv.k.sign(message)
}

// Remaining returns how many signatures this key can still make.
func (priv *PrivateKey) Remaining() (uint64, error) { return priv.k.remaining() }

// SetReservation makes the key reserve n leaves at a time (default 1): fewer
// writes to the store, and up to n-1 leaves lost when the process ends.
func (priv *PrivateKey) SetReservation(n int) { priv.k.setReservation(n) }

// Export returns the secret key and the first unreserved leaf. THE RESULT CAN
// MAKE A SECOND SIGNER. Using it with a store other than this key's reuses
// leaves unless this key never signs again; see [ImportPrivateKey]. NIST SP
// 800-208 forbids exporting keys from validated modules.
func (priv *PrivateKey) Export() ([]byte, error) { return priv.k.export(magicXMSS) }

// String names the key without revealing it.
func (priv PrivateKey) String() string { return "XMSS private key" }

// GoString is like String.
func (priv PrivateKey) GoString() string { return priv.String() }

// MTPrivateKey is an XMSS^MT private key bound to an [lms.Store]. Everything
// said about [PrivateKey] applies to it. One tree per layer is held at a time,
// and making a new one costs as much as an XMSS key of its height.
type MTPrivateKey struct{ k *signer }

// NewMTPrivateKey is [NewPrivateKey] for XMSS^MT.
func NewMTPrivateKey(set MTParameterSet, secretSeed, prfKey, publicSeed []byte, store lms.Store) (*MTPrivateKey, error) {
	k, err := newSigner(uint32(set), true, secretSeed, prfKey, publicSeed, store)
	if err != nil {
		return nil, err
	}
	return &MTPrivateKey{k}, nil
}

// GenerateMTKey is [GenerateKey] for XMSS^MT.
func GenerateMTKey(random io.Reader, set MTParameterSet, store lms.Store) (*MTPrivateKey, error) {
	a, b, c, err := generate(random, uint32(set), true)
	if err != nil {
		return nil, err
	}
	return NewMTPrivateKey(set, a, b, c, store)
}

// ImportMTPrivateKey is [ImportPrivateKey] for XMSS^MT.
func ImportMTPrivateKey(data []byte, store lms.Store) (*MTPrivateKey, error) {
	k, err := importSigner(data, store, magicMT)
	if err != nil {
		return nil, err
	}
	return &MTPrivateKey{k}, nil
}

// PublicKey returns the public key.
func (priv *MTPrivateKey) PublicKey() MTPublicKey { return bytes.Clone(priv.k.public) }

// Public returns the [MTPublicKey], as [crypto.Signer] requires.
func (priv *MTPrivateKey) Public() crypto.PublicKey { return priv.PublicKey() }

// Sign is [PrivateKey.Sign] for XMSS^MT.
func (priv *MTPrivateKey) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := checkOptions(opts); err != nil {
		return nil, err
	}
	return priv.k.sign(message)
}

// Remaining is [PrivateKey.Remaining].
func (priv *MTPrivateKey) Remaining() (uint64, error) { return priv.k.remaining() }

// SetReservation is [PrivateKey.SetReservation].
func (priv *MTPrivateKey) SetReservation(n int) { priv.k.setReservation(n) }

// Export is [PrivateKey.Export], with the same danger.
func (priv *MTPrivateKey) Export() ([]byte, error) { return priv.k.export(magicMT) }

// String names the key without revealing it.
func (priv MTPrivateKey) String() string { return "XMSS^MT private key" }

// GoString is like String.
func (priv MTPrivateKey) GoString() string { return priv.String() }

// checkOptions accepts nil and crypto.Hash(0): the message itself is signed.
// Options of another kind are refused, since dropping them would lose what
// they ask for, a context for one.
func checkOptions(opts crypto.SignerOpts) error {
	if h, ok := opts.(crypto.Hash); opts == nil || ok && h == 0 {
		return nil
	}
	return errs.New(errs.ErrUnsupported, "xmss: the options must be nil or crypto.Hash(0): the message is signed, not a digest of it")
}
