// The parameter tables of RFC 8554 section 9 and SP 800-208 section 4.

package lms

// Type is an LMS parameter set, by its IANA code. M is the node size in bytes
// and H the height of the tree, which gives 2^H signatures.
type Type uint32

// The LMS parameter sets.
const (
	SHA256_M32_H5  Type = 5
	SHA256_M32_H10 Type = 6
	SHA256_M32_H15 Type = 7
	SHA256_M32_H20 Type = 8
	SHA256_M32_H25 Type = 9
	SHA256_M24_H5  Type = 10
	SHA256_M24_H10 Type = 11
	SHA256_M24_H15 Type = 12
	SHA256_M24_H20 Type = 13
	SHA256_M24_H25 Type = 14
	SHAKE_M32_H5   Type = 15
	SHAKE_M32_H10  Type = 16
	SHAKE_M32_H15  Type = 17
	SHAKE_M32_H20  Type = 18
	SHAKE_M32_H25  Type = 19
	SHAKE_M24_H5   Type = 20
	SHAKE_M24_H10  Type = 21
	SHAKE_M24_H15  Type = 22
	SHAKE_M24_H20  Type = 23
	SHAKE_M24_H25  Type = 24
)

// OTSType is an LM-OTS parameter set, by its IANA code. N is the hash size in
// bytes and W the Winternitz width: a larger W gives shorter, slower
// signatures.
type OTSType uint32

// The LM-OTS parameter sets.
const (
	SHA256_N32_W1 OTSType = 1
	SHA256_N32_W2 OTSType = 2
	SHA256_N32_W4 OTSType = 3
	SHA256_N32_W8 OTSType = 4
	SHA256_N24_W1 OTSType = 5
	SHA256_N24_W2 OTSType = 6
	SHA256_N24_W4 OTSType = 7
	SHA256_N24_W8 OTSType = 8
	SHAKE_N32_W1  OTSType = 9
	SHAKE_N32_W2  OTSType = 10
	SHAKE_N32_W4  OTSType = 11
	SHAKE_N32_W8  OTSType = 12
	SHAKE_N24_W1  OTSType = 13
	SHAKE_N24_W2  OTSType = 14
	SHAKE_N24_W4  OTSType = 15
	SHAKE_N24_W8  OTSType = 16
)
