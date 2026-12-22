package openpgp

import (
	"recursiveai.org/go/onecrypto/argon2"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// budget bounds the passphrase hashing of one call, over every passphrase and
// every packet that asks for one.
type budget struct {
	limits argon2.Limits
	calls  int
	argon  uint64 // KiB of memory times passes spent
}

const (
	maxDerivations = 64
	// argonFactor is how many derivations of the largest permitted memory one
	// call may make.
	argonFactor = 4
)

// deriveKey turns a passphrase into a key of size octets (RFC 9580 3.7). The
// caller clears the result.
func (b *budget) deriveKey(s *packet.S2K, passphrase []byte, size int) ([]byte, error) {
	if b.calls++; b.calls > maxDerivations {
		return nil, limited("passphrase derivation count")
	}
	switch s.Type {
	case packet.S2KSimple, packet.S2KSalted, packet.S2KIterated:
	case packet.S2KArgon2:
		return b.argon2Key(s, passphrase, size)
	default:
		return nil, unsupported("this string-to-key type")
	}
	info, ok := hashFor(s.Hash)
	if !ok {
		return nil, unsupported("this string-to-key hash")
	}
	// The input of one context: the salt and passphrase, repeated up to the
	// count for the iterated type and once otherwise.
	unit := append(append(make([]byte, 0, len(s.Salt)+len(passphrase)), s.Salt...), passphrase...)
	defer clear(unit)
	total := len(unit)
	if s.Type == packet.S2KIterated {
		total = max(total, s.Octets())
	}
	// Short inputs are hashed many at a time.
	block := unit
	if len(unit) > 0 && total > len(unit) {
		repeat := min(total/len(unit), 1+(32<<10)/len(unit))
		block = make([]byte, 0, repeat*len(unit))
		for range repeat {
			block = append(block, unit...)
		}
		defer clear(block)
	}
	key := make([]byte, 0, size+64)
	for i := 0; len(key) < size; i++ {
		h := info.new()
		h.Write(make([]byte, i))
		for left := total; left > 0; {
			n := min(left, len(block))
			h.Write(block[:n])
			left -= n
		}
		key = h.Sum(key)
	}
	return key[:size], nil
}

func (b *budget) argon2Key(s *packet.S2K, passphrase []byte, size int) ([]byte, error) {
	// RFC 9580 3.7.1.4: at least 8 KiB for each lane, at most 2^31 KiB.
	if s.MemoryExponent > 31 || s.Passes == 0 || s.Parallelism == 0 || uint64(1)<<s.MemoryExponent < 8*uint64(s.Parallelism) {
		return nil, malformed("Argon2 parameters")
	}
	memory := uint64(1) << s.MemoryExponent
	largest := uint64(b.limits.MaxMemory)
	if largest == 0 {
		largest = argon2.DefaultMaxMemory
	}
	if b.argon += memory * uint64(s.Passes); memory > largest || b.argon > argonFactor*largest {
		return nil, limited("Argon2 memory")
	}
	return b.limits.Key(passphrase, s.Salt, argon2.Params{Passes: uint32(s.Passes), Memory: uint32(memory), Lanes: uint32(s.Parallelism)}, size)
}
