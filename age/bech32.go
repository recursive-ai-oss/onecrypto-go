package age

import (
	"crypto/subtle"
	"strings"
)

// Bech32 (BIP 173) without its length limit. Identities are secrets, so the
// characters are mapped by scanning the alphabet and the checksum uses masks
// instead of branches.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32Generator = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func polymod(chk uint32, v byte) uint32 {
	top := chk >> 25
	chk = (chk&0x1ffffff)<<5 ^ uint32(v)
	for i, g := range bech32Generator {
		chk ^= g & -(top >> i & 1)
	}
	return chk
}

func hrpChecksum(hrp string) uint32 {
	chk := uint32(1)
	for i := range len(hrp) {
		chk = polymod(chk, hrp[i]>>5)
	}
	chk = polymod(chk, 0)
	for i := range len(hrp) {
		chk = polymod(chk, hrp[i]&31)
	}
	return chk
}

// encodeBech32 returns the lowercase encoding of data under the lowercase hrp.
func encodeBech32(hrp string, data []byte) string {
	out := append([]byte(hrp), '1')
	chk := hrpChecksum(hrp)
	emit := func(v byte) {
		var c byte
		for i := range len(bech32Charset) {
			c = byte(subtle.ConstantTimeSelect(subtle.ConstantTimeByteEq(v, byte(i)), int(bech32Charset[i]), int(c)))
		}
		out = append(out, c)
	}
	var acc uint32
	bits := 0
	group := func(v byte) {
		chk = polymod(chk, v)
		emit(v)
	}
	for _, b := range data {
		acc, bits = acc<<8|uint32(b), bits+8
		for bits >= 5 {
			bits -= 5
			group(byte(acc>>bits) & 31)
		}
	}
	if bits > 0 {
		group(byte(acc<<(5-bits)) & 31)
	}
	for range 6 {
		chk = polymod(chk, 0)
	}
	chk ^= 1
	for i := range 6 {
		emit(byte(chk>>(5*(5-i))) & 31)
	}
	return string(out)
}

// foldCase returns s in lowercase and whether it mixes cases, without a branch
// on any of its characters.
func foldCase(s string) (string, bool) {
	out := []byte(s)
	upper, lower := 0, 0
	for i, c := range out {
		u := inRange(c, 'A', 'Z')
		upper |= u
		lower |= inRange(c, 'a', 'z')
		out[i] = c + byte(u<<5)
	}
	return string(out), upper&lower == 1
}

func inRange(c, from, to byte) int {
	return subtle.ConstantTimeLessOrEq(int(from), int(c)) & subtle.ConstantTimeLessOrEq(int(c), int(to))
}

// upper is strings.ToUpper for the ASCII of an identity, without a branch on it.
func upper(s string) string {
	out := []byte(s)
	for i, c := range out {
		out[i] = c - byte(inRange(c, 'a', 'z')<<5)
	}
	return string(out)
}

// decodeBech32 returns the lowercase hrp and the data. The string must be all
// lowercase or all uppercase.
func decodeBech32(s string) (hrp string, data []byte, ok bool) {
	lower, mixed := foldCase(s)
	if mixed {
		return "", nil, false
	}
	sep := strings.LastIndexByte(lower, '1')
	if sep < 1 || sep+7 > len(lower) || len(s) > 4096 {
		return "", nil, false
	}
	hrp = lower[:sep]
	for i := range len(hrp) {
		if hrp[i] < 33 || hrp[i] > 126 {
			return "", nil, false
		}
	}
	chk := hrpChecksum(hrp)
	rest := lower[sep+1:]
	valid := 1
	var acc uint32
	bits := 0
	for i := range len(rest) {
		v, found := 0, 0
		for j := range len(bech32Charset) {
			eq := subtle.ConstantTimeByteEq(rest[i], bech32Charset[j])
			v = subtle.ConstantTimeSelect(eq, j, v)
			found |= eq
		}
		valid &= found
		chk = polymod(chk, byte(v))
		if i < len(rest)-6 {
			acc, bits = acc<<5|uint32(v), bits+5
			if bits >= 8 {
				bits -= 8
				data = append(data, byte(acc>>bits))
			}
		}
	}
	// BIP 173: the padding is at most four bits, all zero.
	if valid != 1 || chk != 1 || bits >= 5 || acc&(1<<bits-1) != 0 {
		return "", nil, false
	}
	return hrp, data, true
}
