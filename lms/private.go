package lms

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
)

// maxHeight bounds the total height of an HSS key, so that a leaf number fits
// in 64 bits.
const maxHeight = 63

// tree is one LMS private key with its hash tree.
type tree struct {
	shape
	seed, id []byte
	nodes    *merkle.Tree
}

// The index values of the derivations below lie above every chain number of
// RFC 8554 appendix A (at most 264), so their inputs never collide.
const (
	deriveRandomizer = 0xfffd
	deriveSeed       = 0xfffe
	deriveIdentifier = 0xffff
)

// derive is the pseudorandom generator of RFC 8554 appendix A, with the hash
// and output size of out.
func (t *tree) derive(out *shape, q uint32, i int) []byte {
	data := append(append([]byte{}, t.id...), u32(q)...)
	data = binary.BigEndian.AppendUint16(data, uint16(i))
	return out.sum(append(data, 0xff), t.seed)
}

// otsPublic is K of the one-time key q.
func (t *tree) otsPublic(q uint32) []byte {
	ends := append(append(append([]byte{}, t.id...), u32(q)...), dPublic...)
	for i := range t.p {
		x := t.derive(&t.shape, q, i)
		t.chain(x, t.id, q, i, 0, 1<<t.w-1)
		ends = append(ends, x...)
	}
	return t.sum(ends)
}

func newTree(s shape, seed, id []byte) *tree {
	t := &tree{shape: s, seed: seed, id: id}
	t.nodes = merkle.New(s.h,
		func(q uint32) []byte { return t.leafNode(t.id, q, t.otsPublic(q)) },
		func(height int, index uint32, left, right []byte) []byte {
			return t.sum(t.id, u32(1<<(t.h-height)+index), dNode, left, right)
		})
	return t
}

func (t *tree) public() []byte {
	b := append(u32(uint32(t.lms)), u32(uint32(t.ots))...)
	return append(append(b, t.id...), t.nodes.Root()...)
}

// appendSignature signs message with leaf q and the randomizer c.
func (t *tree) appendSignature(dst []byte, q uint32, message, c []byte) []byte {
	dst = append(append(dst, u32(q)...), u32(uint32(t.ots))...)
	dst = append(dst, c...)
	for i, a := range t.digits(t.sum(t.id, u32(q), dMessage, c, message)) {
		x := t.derive(&t.shape, q, i)
		t.chain(x, t.id, q, i, 0, a)
		dst = append(dst, x...)
	}
	dst = append(dst, u32(uint32(t.lms))...)
	return t.nodes.AppendPath(dst, q)
}

// signer is the common part of the two private key types.
type signer struct {
	mu     sync.Mutex
	shapes []shape
	seed   []byte // of the top tree
	id     []byte
	trees  []*tree  // trees[0] is the top; the others follow the leaf in use
	number []uint64 // which tree of its level each one is
	state  *hbsstate.Reserver
}

// below returns the height of the trees under level i, itself included.
func (k *signer) below(i int) (h int) {
	for _, s := range k.shapes[i:] {
		h += s.h
	}
	return h
}

func newSigner(levels []Params, seed, identifier []byte, store Store, kind string) (*signer, error) {
	if len(levels) < 1 || len(levels) > MaxLevels {
		return nil, errs.New(errs.ErrUnsupported, "lms: an HSS key has 1 to 8 levels")
	}
	k := &signer{}
	height := 0
	for _, p := range levels {
		s, err := shapeOf(p.Type, p.OTS)
		if err != nil {
			return nil, err
		}
		k.shapes = append(k.shapes, s)
		height += s.h
	}
	if height > maxHeight {
		return nil, errs.New(errs.ErrUnsupported, "lms: the total tree height exceeds 63")
	}
	if len(seed) != k.shapes[0].n {
		return nil, errs.New(errs.ErrFormat, "lms: the seed must be as long as the hash of the top tree")
	}
	if len(identifier) != 16 {
		return nil, errs.New(errs.ErrFormat, "lms: the identifier must be 16 bytes")
	}
	if store == nil {
		return nil, errs.Wrap(ErrState, "lms: no state store", nil)
	}
	k.seed, k.id = bytes.Clone(seed), bytes.Clone(identifier)
	k.trees = make([]*tree, len(levels))
	k.number = make([]uint64, len(levels))
	k.trees[0] = newTree(k.shapes[0], k.seed, k.id)

	// The state belongs to the public key and to the shape of every level: a
	// key with other lower levels numbers its leaves differently.
	owner := append([]byte("onecrypto "+kind+" state"), k.trees[0].public()...)
	for _, s := range k.shapes {
		owner = append(append(owner, u32(uint32(s.lms))...), u32(uint32(s.ots))...)
	}
	k.state = hbsstate.New(store, sha256.Sum256(owner), 1<<height)
	return k, nil
}

// signature is one level of an HSS signature.
type signature struct{ public, sig []byte }

// sign reserves a leaf and signs with it, returning one signature per level.
func (k *signer) sign(random io.Reader, message []byte) ([]signature, error) {
	if random == nil {
		random = rand.Reader
	}
	// The randomizer is drawn first so that a failing reader costs no leaf.
	c := make([]byte, k.shapes[len(k.shapes)-1].n)
	if _, err := io.ReadFull(random, c); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	leaf, err := k.state.Take()
	if err != nil {
		return nil, err
	}
	levels := len(k.shapes)
	out := make([]signature, levels)
	q := func(i int) uint32 { return uint32(leaf >> k.below(i+1) & (1<<k.shapes[i].h - 1)) }
	for i := 1; i < levels; i++ {
		parent, pq := k.trees[i-1], q(i-1)
		if n := leaf >> k.below(i); k.trees[i] == nil || k.number[i] != n {
			s := k.shapes[i]
			k.trees[i] = newTree(s, parent.derive(&s, pq, deriveSeed), parent.derive(&s, pq, deriveIdentifier)[:16])
			k.number[i] = n
		}
		// The parent's leaf signs the same child key every time, so the
		// randomizer must be derived: a fresh one would be a second message.
		public := k.trees[i].public()
		out[i].public = public
		out[i-1].sig = parent.appendSignature(nil, pq, public, parent.derive(&parent.shape, pq, deriveRandomizer))
	}
	out[0].public = k.trees[0].public()
	out[levels-1].sig = k.trees[levels-1].appendSignature(nil, q(levels-1), message, c)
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

// The export format: magic, level count, the type codes of each level, the
// seed, the identifier and the first unreserved leaf.
func (k *signer) export(magic string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	next, err := k.state.Unreserved()
	if err != nil {
		return nil, err
	}
	b := append([]byte(magic), byte(len(k.shapes)))
	for _, s := range k.shapes {
		b = append(append(b, u32(uint32(s.lms))...), u32(uint32(s.ots))...)
	}
	b = append(append(b, k.seed...), k.id...)
	return binary.BigEndian.AppendUint64(b, next), nil
}

const (
	magicLMS = "LMSK1"
	magicHSS = "HSSK1"
)

type exported struct {
	levels   []Params
	seed, id []byte
	next     uint64
}

func parseExport(data []byte, magic string) (*exported, error) {
	bad := errs.New(errs.ErrFormat, "lms: not an exported private key of this type")
	if len(data) < len(magic)+1 || string(data[:len(magic)]) != magic {
		return nil, bad
	}
	levels := int(data[len(magic)])
	data = data[len(magic)+1:]
	if levels < 1 || levels > MaxLevels || len(data) < 8*levels {
		return nil, bad
	}
	e := &exported{}
	for range levels {
		e.levels = append(e.levels, Params{
			Type(binary.BigEndian.Uint32(data)), OTSType(binary.BigEndian.Uint32(data[4:])),
		})
		data = data[8:]
	}
	top, err := shapeOf(e.levels[0].Type, e.levels[0].OTS)
	if err != nil {
		return nil, err
	}
	if len(data) != top.n+16+8 {
		return nil, bad
	}
	e.seed, e.id = data[:top.n], data[top.n:top.n+16]
	e.next = binary.BigEndian.Uint64(data[top.n+16:])
	return e, nil
}

func importSigner(data []byte, store Store, magic, kind string) (*signer, error) {
	e, err := parseExport(data, magic)
	if err != nil {
		return nil, err
	}
	if magic == magicLMS && len(e.levels) != 1 {
		return nil, errs.New(errs.ErrFormat, "lms: an LMS key has one level")
	}
	k, err := newSigner(e.levels, e.seed, e.id, store, kind)
	if err != nil {
		return nil, err
	}
	if err := k.state.Skip(e.next); err != nil {
		return nil, err
	}
	return k, nil
}

func generate(random io.Reader, levels []Params) (seed, id []byte, err error) {
	if len(levels) == 0 {
		return nil, nil, errs.New(errs.ErrUnsupported, "lms: an HSS key has 1 to 8 levels")
	}
	s, err := shapeOf(levels[0].Type, levels[0].OTS)
	if err != nil {
		return nil, nil, err
	}
	if random == nil {
		random = rand.Reader
	}
	b := make([]byte, s.n+16)
	if _, err := io.ReadFull(random, b); err != nil {
		return nil, nil, err
	}
	return b[:s.n], b[s.n:], nil
}

// PrivateKey is an LMS private key bound to a [Store]. It implements
// [crypto.Signer] and is safe for concurrent use.
//
// Every signature uses up one of 2^h leaves, recorded in the store before the
// signature is computed; a crash or an error afterwards loses the leaf and
// never repeats it. Signers that share one store may hold the same key. Signers
// with different stores must not: a second key made from the same seed or the
// same exported bytes with another store reuses leaves and breaks the key. Do
// not copy a key to another machine, and do not restore a store from a backup.
//
// Making a key computes its whole tree: a moment at height 5 or 10, minutes at
// height 20 and hours at height 25.
type PrivateKey struct{ k *signer }

// NewPrivateKey builds the key of a seed and identifier (RFC 8554 appendix A).
// The seed, as long as the hash (24 or 32 bytes), must be secret and uniformly
// random; the identifier is 16 bytes, unique to this key.
//
// The caller must pass the store that already holds this key's state, if it has
// ever signed; see [PrivateKey].
func NewPrivateKey(params Params, seed, identifier []byte, store Store) (*PrivateKey, error) {
	k, err := newSigner([]Params{params}, seed, identifier, store, "LMS")
	if err != nil {
		return nil, err
	}
	return &PrivateKey{k}, nil
}

// GenerateKey makes a new key from random, or from crypto/rand if random is
// nil (a reader is meant for tests). store must be new.
func GenerateKey(random io.Reader, params Params, store Store) (*PrivateKey, error) {
	seed, id, err := generate(random, []Params{params})
	if err != nil {
		return nil, err
	}
	return NewPrivateKey(params, seed, id, store)
}

// ImportPrivateKey loads the output of [PrivateKey.Export] and moves store up
// to the leaf recorded in it. The bytes must come from a trusted source: they
// name the tree heights, and so the time this takes.
//
// An export does not know what was signed after it was made. Only the store
// that the key has been using does, so importing into any other store is safe
// only if the exporting key never signs again after the export.
func ImportPrivateKey(data []byte, store Store) (*PrivateKey, error) {
	k, err := importSigner(data, store, magicLMS, "LMS")
	if err != nil {
		return nil, err
	}
	return &PrivateKey{k}, nil
}

// PublicKey returns the public key.
func (priv *PrivateKey) PublicKey() PublicKey { return priv.k.trees[0].public() }

// Public returns the [PublicKey], as [crypto.Signer] requires.
func (priv *PrivateKey) Public() crypto.PublicKey { return priv.PublicKey() }

// Sign signs message itself, so opts must be nil or crypto.Hash(0). The
// randomizer is read from random, or from crypto/rand if random is nil.
//
// It returns [ErrExhausted] when no leaf is left and [ErrState] when the store
// cannot reserve one; no signature is returned in either case.
func (priv *PrivateKey) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := checkOptions(opts); err != nil {
		return nil, err
	}
	s, err := priv.k.sign(random, message)
	if err != nil {
		return nil, err
	}
	return s[0].sig, nil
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
func (priv *PrivateKey) Export() ([]byte, error) { return priv.k.export(magicLMS) }

// String names the key without revealing it.
func (priv PrivateKey) String() string { return "LMS private key" }

// GoString is like String.
func (priv PrivateKey) GoString() string { return priv.String() }

// HSSPrivateKey is an HSS private key bound to a [Store]. Everything said about
// [PrivateKey] applies to it; its leaves number 2 to the power of the summed
// tree heights.
//
// The lower trees are derived from the top seed, so the key is fully given by
// the seed, the identifier and the levels, and only one lower tree per level is
// held at a time.
type HSSPrivateKey struct{ k *signer }

// NewHSSPrivateKey builds a key of 1 to 8 levels, the top first. seed and
// identifier are those of the top tree, as for [NewPrivateKey].
func NewHSSPrivateKey(levels []Params, seed, identifier []byte, store Store) (*HSSPrivateKey, error) {
	k, err := newSigner(levels, seed, identifier, store, "HSS")
	if err != nil {
		return nil, err
	}
	return &HSSPrivateKey{k}, nil
}

// GenerateHSSKey is [GenerateKey] for HSS.
func GenerateHSSKey(random io.Reader, levels []Params, store Store) (*HSSPrivateKey, error) {
	seed, id, err := generate(random, levels)
	if err != nil {
		return nil, err
	}
	return NewHSSPrivateKey(levels, seed, id, store)
}

// ImportHSSPrivateKey is [ImportPrivateKey] for HSS.
func ImportHSSPrivateKey(data []byte, store Store) (*HSSPrivateKey, error) {
	k, err := importSigner(data, store, magicHSS, "HSS")
	if err != nil {
		return nil, err
	}
	return &HSSPrivateKey{k}, nil
}

// PublicKey returns the public key.
func (priv *HSSPrivateKey) PublicKey() HSSPublicKey {
	return append(u32(uint32(len(priv.k.shapes))), priv.k.trees[0].public()...)
}

// Public returns the [HSSPublicKey], as [crypto.Signer] requires.
func (priv *HSSPrivateKey) Public() crypto.PublicKey { return priv.PublicKey() }

// Sign is [PrivateKey.Sign] for HSS.
func (priv *HSSPrivateKey) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := checkOptions(opts); err != nil {
		return nil, err
	}
	levels, err := priv.k.sign(random, message)
	if err != nil {
		return nil, err
	}
	out := u32(uint32(len(levels) - 1))
	for i, l := range levels {
		if i > 0 {
			out = append(out, l.public...)
		}
		out = append(out, l.sig...)
	}
	return out, nil
}

// Remaining is [PrivateKey.Remaining].
func (priv *HSSPrivateKey) Remaining() (uint64, error) { return priv.k.remaining() }

// SetReservation is [PrivateKey.SetReservation].
func (priv *HSSPrivateKey) SetReservation(n int) { priv.k.setReservation(n) }

// Export is [PrivateKey.Export], with the same danger.
func (priv *HSSPrivateKey) Export() ([]byte, error) { return priv.k.export(magicHSS) }

// String names the key without revealing it.
func (priv HSSPrivateKey) String() string { return "HSS private key" }

// GoString is like String.
func (priv HSSPrivateKey) GoString() string { return priv.String() }

// checkOptions accepts nil and crypto.Hash(0): the message itself is signed.
// Options of another kind are refused, since dropping them would lose what
// they ask for, a context for one.
func checkOptions(opts crypto.SignerOpts) error {
	if h, ok := opts.(crypto.Hash); opts == nil || ok && h == 0 {
		return nil
	}
	return errs.New(errs.ErrUnsupported, "lms: the options must be nil or crypto.Hash(0): the message is signed, not a digest of it")
}
