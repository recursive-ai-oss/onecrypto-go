package packet

// The string-to-key specifier types (RFC 9580 3.7.1).
const (
	S2KSimple   uint8 = 0
	S2KSalted   uint8 = 1
	S2KIterated uint8 = 3
	S2KArgon2   uint8 = 4
	// S2KGNU is GnuPG's private type for a key whose secret is elsewhere.
	S2KGNU uint8 = 101
)

// S2K is a string-to-key specifier (RFC 9580 3.7).
type S2K struct {
	Type uint8
	// Hash is set for the simple, salted and iterated types.
	Hash HashAlgorithm
	// Salt is 8 octets for salted and iterated, 16 for Argon2.
	Salt []byte
	// Count is the coded octet count of the iterated type.
	Count uint8
	// Passes, Parallelism and MemoryExponent are the Argon2 parameters: the
	// memory is 1<<MemoryExponent KiB.
	Passes, Parallelism, MemoryExponent uint8
	// Extra holds what follows the type octet of a GNU specifier.
	Extra []byte
}

// Octets returns the number of octets the iterated type hashes.
func (s *S2K) Octets() int { return (16 + int(s.Count&15)) << (s.Count>>4 + 6) }

func (s *S2K) append(dst []byte) []byte {
	dst = append(dst, s.Type)
	switch s.Type {
	case S2KSimple:
		dst = append(dst, byte(s.Hash))
	case S2KSalted:
		dst = append(append(dst, byte(s.Hash)), s.Salt...)
	case S2KIterated:
		dst = append(append(append(dst, byte(s.Hash)), s.Salt...), s.Count)
	case S2KArgon2:
		dst = append(append(dst, s.Salt...), s.Passes, s.Parallelism, s.MemoryExponent)
	default:
		dst = append(dst, s.Extra...)
	}
	return dst
}

// readS2K reads a specifier. ok is false for an unknown type, whose length
// cannot be known.
func readS2K(c *cursor) (s *S2K, ok bool) {
	s = &S2K{Type: c.byte()}
	switch s.Type {
	case S2KSimple:
		s.Hash = HashAlgorithm(c.byte())
	case S2KSalted:
		s.Hash = HashAlgorithm(c.byte())
		s.Salt = c.take(8)
	case S2KIterated:
		s.Hash = HashAlgorithm(c.byte())
		s.Salt = c.take(8)
		s.Count = c.byte()
	case S2KArgon2:
		s.Salt = c.take(16)
		s.Passes, s.Parallelism, s.MemoryExponent = c.byte(), c.byte(), c.byte()
	case S2KGNU:
		// Hash octet, "GNU", mode, and for a smartcard the serial number.
		start := c.b
		head := c.take(5)
		if len(head) != 5 || string(head[1:4]) != "GNU" {
			c.bad = true
			return s, false
		}
		n := 5
		if head[4] == 2 {
			sn := int(c.byte())
			c.take(sn)
			n += 1 + sn
		}
		if !c.bad {
			s.Extra = start[:n]
		}
	default:
		return s, false
	}
	return s, true
}
