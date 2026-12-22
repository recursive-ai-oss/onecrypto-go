package xmss

// ParameterSet is an XMSS parameter set, by its registry code (RFC 8391
// section 8 and SP 800-208 section 5). A name reads hash, tree height and
// output size in bits; SHAKE_10_256 is SHAKE128 and SHAKE_10_512 is SHAKE256
// (RFC 8391), while the SHAKE256_ sets are those of SP 800-208.
type ParameterSet uint32

// The XMSS parameter sets.
const (
	SHA2_10_256     ParameterSet = 1
	SHA2_16_256     ParameterSet = 2
	SHA2_20_256     ParameterSet = 3
	SHA2_10_512     ParameterSet = 4
	SHA2_16_512     ParameterSet = 5
	SHA2_20_512     ParameterSet = 6
	SHAKE_10_256    ParameterSet = 7
	SHAKE_16_256    ParameterSet = 8
	SHAKE_20_256    ParameterSet = 9
	SHAKE_10_512    ParameterSet = 10
	SHAKE_16_512    ParameterSet = 11
	SHAKE_20_512    ParameterSet = 12
	SHA2_10_192     ParameterSet = 13
	SHA2_16_192     ParameterSet = 14
	SHA2_20_192     ParameterSet = 15
	SHAKE256_10_256 ParameterSet = 16
	SHAKE256_16_256 ParameterSet = 17
	SHAKE256_20_256 ParameterSet = 18
	SHAKE256_10_192 ParameterSet = 19
	SHAKE256_16_192 ParameterSet = 20
	SHAKE256_20_192 ParameterSet = 21
)

// MTParameterSet is an XMSS^MT parameter set, by its registry code. A name
// reads hash, total height, number of layers and output size in bits.
type MTParameterSet uint32

// The XMSS^MT parameter sets.
const (
	MT_SHA2_20_2_256      MTParameterSet = 1
	MT_SHA2_20_4_256      MTParameterSet = 2
	MT_SHA2_40_2_256      MTParameterSet = 3
	MT_SHA2_40_4_256      MTParameterSet = 4
	MT_SHA2_40_8_256      MTParameterSet = 5
	MT_SHA2_60_3_256      MTParameterSet = 6
	MT_SHA2_60_6_256      MTParameterSet = 7
	MT_SHA2_60_12_256     MTParameterSet = 8
	MT_SHA2_20_2_512      MTParameterSet = 9
	MT_SHA2_20_4_512      MTParameterSet = 10
	MT_SHA2_40_2_512      MTParameterSet = 11
	MT_SHA2_40_4_512      MTParameterSet = 12
	MT_SHA2_40_8_512      MTParameterSet = 13
	MT_SHA2_60_3_512      MTParameterSet = 14
	MT_SHA2_60_6_512      MTParameterSet = 15
	MT_SHA2_60_12_512     MTParameterSet = 16
	MT_SHAKE_20_2_256     MTParameterSet = 17
	MT_SHAKE_20_4_256     MTParameterSet = 18
	MT_SHAKE_40_2_256     MTParameterSet = 19
	MT_SHAKE_40_4_256     MTParameterSet = 20
	MT_SHAKE_40_8_256     MTParameterSet = 21
	MT_SHAKE_60_3_256     MTParameterSet = 22
	MT_SHAKE_60_6_256     MTParameterSet = 23
	MT_SHAKE_60_12_256    MTParameterSet = 24
	MT_SHAKE_20_2_512     MTParameterSet = 25
	MT_SHAKE_20_4_512     MTParameterSet = 26
	MT_SHAKE_40_2_512     MTParameterSet = 27
	MT_SHAKE_40_4_512     MTParameterSet = 28
	MT_SHAKE_40_8_512     MTParameterSet = 29
	MT_SHAKE_60_3_512     MTParameterSet = 30
	MT_SHAKE_60_6_512     MTParameterSet = 31
	MT_SHAKE_60_12_512    MTParameterSet = 32
	MT_SHA2_20_2_192      MTParameterSet = 33
	MT_SHA2_20_4_192      MTParameterSet = 34
	MT_SHA2_40_2_192      MTParameterSet = 35
	MT_SHA2_40_4_192      MTParameterSet = 36
	MT_SHA2_40_8_192      MTParameterSet = 37
	MT_SHA2_60_3_192      MTParameterSet = 38
	MT_SHA2_60_6_192      MTParameterSet = 39
	MT_SHA2_60_12_192     MTParameterSet = 40
	MT_SHAKE256_20_2_256  MTParameterSet = 41
	MT_SHAKE256_20_4_256  MTParameterSet = 42
	MT_SHAKE256_40_2_256  MTParameterSet = 43
	MT_SHAKE256_40_4_256  MTParameterSet = 44
	MT_SHAKE256_40_8_256  MTParameterSet = 45
	MT_SHAKE256_60_3_256  MTParameterSet = 46
	MT_SHAKE256_60_6_256  MTParameterSet = 47
	MT_SHAKE256_60_12_256 MTParameterSet = 48
	MT_SHAKE256_20_2_192  MTParameterSet = 49
	MT_SHAKE256_20_4_192  MTParameterSet = 50
	MT_SHAKE256_40_2_192  MTParameterSet = 51
	MT_SHAKE256_40_4_192  MTParameterSet = 52
	MT_SHAKE256_40_8_192  MTParameterSet = 53
	MT_SHAKE256_60_3_192  MTParameterSet = 54
	MT_SHAKE256_60_6_192  MTParameterSet = 55
	MT_SHAKE256_60_12_192 MTParameterSet = 56
)
