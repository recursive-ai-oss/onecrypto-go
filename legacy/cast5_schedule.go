// Code generated from RFC 2144 section 2.4; DO NOT EDIT.

package legacy

// cast5Schedule sets k to the subkeys K1 to K32 of the padded key in x.
func cast5Schedule(k *[32]uint32, x *[16]byte) {
	var z [16]byte
	putWord(&z, 0, getWord(x, 0)^cast5S[4][x[13]]^cast5S[5][x[15]]^cast5S[6][x[12]]^cast5S[7][x[14]]^cast5S[6][x[8]])
	putWord(&z, 4, getWord(x, 8)^cast5S[4][z[0]]^cast5S[5][z[2]]^cast5S[6][z[1]]^cast5S[7][z[3]]^cast5S[7][x[10]])
	putWord(&z, 8, getWord(x, 12)^cast5S[4][z[7]]^cast5S[5][z[6]]^cast5S[6][z[5]]^cast5S[7][z[4]]^cast5S[4][x[9]])
	putWord(&z, 12, getWord(x, 4)^cast5S[4][z[10]]^cast5S[5][z[9]]^cast5S[6][z[11]]^cast5S[7][z[8]]^cast5S[5][x[11]])
	k[0] = cast5S[4][z[8]] ^ cast5S[5][z[9]] ^ cast5S[6][z[7]] ^ cast5S[7][z[6]] ^ cast5S[4][z[2]]
	k[1] = cast5S[4][z[10]] ^ cast5S[5][z[11]] ^ cast5S[6][z[5]] ^ cast5S[7][z[4]] ^ cast5S[5][z[6]]
	k[2] = cast5S[4][z[12]] ^ cast5S[5][z[13]] ^ cast5S[6][z[3]] ^ cast5S[7][z[2]] ^ cast5S[6][z[9]]
	k[3] = cast5S[4][z[14]] ^ cast5S[5][z[15]] ^ cast5S[6][z[1]] ^ cast5S[7][z[0]] ^ cast5S[7][z[12]]
	putWord(x, 0, getWord(&z, 8)^cast5S[4][z[5]]^cast5S[5][z[7]]^cast5S[6][z[4]]^cast5S[7][z[6]]^cast5S[6][z[0]])
	putWord(x, 4, getWord(&z, 0)^cast5S[4][x[0]]^cast5S[5][x[2]]^cast5S[6][x[1]]^cast5S[7][x[3]]^cast5S[7][z[2]])
	putWord(x, 8, getWord(&z, 4)^cast5S[4][x[7]]^cast5S[5][x[6]]^cast5S[6][x[5]]^cast5S[7][x[4]]^cast5S[4][z[1]])
	putWord(x, 12, getWord(&z, 12)^cast5S[4][x[10]]^cast5S[5][x[9]]^cast5S[6][x[11]]^cast5S[7][x[8]]^cast5S[5][z[3]])
	k[4] = cast5S[4][x[3]] ^ cast5S[5][x[2]] ^ cast5S[6][x[12]] ^ cast5S[7][x[13]] ^ cast5S[4][x[8]]
	k[5] = cast5S[4][x[1]] ^ cast5S[5][x[0]] ^ cast5S[6][x[14]] ^ cast5S[7][x[15]] ^ cast5S[5][x[13]]
	k[6] = cast5S[4][x[7]] ^ cast5S[5][x[6]] ^ cast5S[6][x[8]] ^ cast5S[7][x[9]] ^ cast5S[6][x[3]]
	k[7] = cast5S[4][x[5]] ^ cast5S[5][x[4]] ^ cast5S[6][x[10]] ^ cast5S[7][x[11]] ^ cast5S[7][x[7]]
	putWord(&z, 0, getWord(x, 0)^cast5S[4][x[13]]^cast5S[5][x[15]]^cast5S[6][x[12]]^cast5S[7][x[14]]^cast5S[6][x[8]])
	putWord(&z, 4, getWord(x, 8)^cast5S[4][z[0]]^cast5S[5][z[2]]^cast5S[6][z[1]]^cast5S[7][z[3]]^cast5S[7][x[10]])
	putWord(&z, 8, getWord(x, 12)^cast5S[4][z[7]]^cast5S[5][z[6]]^cast5S[6][z[5]]^cast5S[7][z[4]]^cast5S[4][x[9]])
	putWord(&z, 12, getWord(x, 4)^cast5S[4][z[10]]^cast5S[5][z[9]]^cast5S[6][z[11]]^cast5S[7][z[8]]^cast5S[5][x[11]])
	k[8] = cast5S[4][z[3]] ^ cast5S[5][z[2]] ^ cast5S[6][z[12]] ^ cast5S[7][z[13]] ^ cast5S[4][z[9]]
	k[9] = cast5S[4][z[1]] ^ cast5S[5][z[0]] ^ cast5S[6][z[14]] ^ cast5S[7][z[15]] ^ cast5S[5][z[12]]
	k[10] = cast5S[4][z[7]] ^ cast5S[5][z[6]] ^ cast5S[6][z[8]] ^ cast5S[7][z[9]] ^ cast5S[6][z[2]]
	k[11] = cast5S[4][z[5]] ^ cast5S[5][z[4]] ^ cast5S[6][z[10]] ^ cast5S[7][z[11]] ^ cast5S[7][z[6]]
	putWord(x, 0, getWord(&z, 8)^cast5S[4][z[5]]^cast5S[5][z[7]]^cast5S[6][z[4]]^cast5S[7][z[6]]^cast5S[6][z[0]])
	putWord(x, 4, getWord(&z, 0)^cast5S[4][x[0]]^cast5S[5][x[2]]^cast5S[6][x[1]]^cast5S[7][x[3]]^cast5S[7][z[2]])
	putWord(x, 8, getWord(&z, 4)^cast5S[4][x[7]]^cast5S[5][x[6]]^cast5S[6][x[5]]^cast5S[7][x[4]]^cast5S[4][z[1]])
	putWord(x, 12, getWord(&z, 12)^cast5S[4][x[10]]^cast5S[5][x[9]]^cast5S[6][x[11]]^cast5S[7][x[8]]^cast5S[5][z[3]])
	k[12] = cast5S[4][x[8]] ^ cast5S[5][x[9]] ^ cast5S[6][x[7]] ^ cast5S[7][x[6]] ^ cast5S[4][x[3]]
	k[13] = cast5S[4][x[10]] ^ cast5S[5][x[11]] ^ cast5S[6][x[5]] ^ cast5S[7][x[4]] ^ cast5S[5][x[7]]
	k[14] = cast5S[4][x[12]] ^ cast5S[5][x[13]] ^ cast5S[6][x[3]] ^ cast5S[7][x[2]] ^ cast5S[6][x[8]]
	k[15] = cast5S[4][x[14]] ^ cast5S[5][x[15]] ^ cast5S[6][x[1]] ^ cast5S[7][x[0]] ^ cast5S[7][x[13]]
	putWord(&z, 0, getWord(x, 0)^cast5S[4][x[13]]^cast5S[5][x[15]]^cast5S[6][x[12]]^cast5S[7][x[14]]^cast5S[6][x[8]])
	putWord(&z, 4, getWord(x, 8)^cast5S[4][z[0]]^cast5S[5][z[2]]^cast5S[6][z[1]]^cast5S[7][z[3]]^cast5S[7][x[10]])
	putWord(&z, 8, getWord(x, 12)^cast5S[4][z[7]]^cast5S[5][z[6]]^cast5S[6][z[5]]^cast5S[7][z[4]]^cast5S[4][x[9]])
	putWord(&z, 12, getWord(x, 4)^cast5S[4][z[10]]^cast5S[5][z[9]]^cast5S[6][z[11]]^cast5S[7][z[8]]^cast5S[5][x[11]])
	k[16] = cast5S[4][z[8]] ^ cast5S[5][z[9]] ^ cast5S[6][z[7]] ^ cast5S[7][z[6]] ^ cast5S[4][z[2]]
	k[17] = cast5S[4][z[10]] ^ cast5S[5][z[11]] ^ cast5S[6][z[5]] ^ cast5S[7][z[4]] ^ cast5S[5][z[6]]
	k[18] = cast5S[4][z[12]] ^ cast5S[5][z[13]] ^ cast5S[6][z[3]] ^ cast5S[7][z[2]] ^ cast5S[6][z[9]]
	k[19] = cast5S[4][z[14]] ^ cast5S[5][z[15]] ^ cast5S[6][z[1]] ^ cast5S[7][z[0]] ^ cast5S[7][z[12]]
	putWord(x, 0, getWord(&z, 8)^cast5S[4][z[5]]^cast5S[5][z[7]]^cast5S[6][z[4]]^cast5S[7][z[6]]^cast5S[6][z[0]])
	putWord(x, 4, getWord(&z, 0)^cast5S[4][x[0]]^cast5S[5][x[2]]^cast5S[6][x[1]]^cast5S[7][x[3]]^cast5S[7][z[2]])
	putWord(x, 8, getWord(&z, 4)^cast5S[4][x[7]]^cast5S[5][x[6]]^cast5S[6][x[5]]^cast5S[7][x[4]]^cast5S[4][z[1]])
	putWord(x, 12, getWord(&z, 12)^cast5S[4][x[10]]^cast5S[5][x[9]]^cast5S[6][x[11]]^cast5S[7][x[8]]^cast5S[5][z[3]])
	k[20] = cast5S[4][x[3]] ^ cast5S[5][x[2]] ^ cast5S[6][x[12]] ^ cast5S[7][x[13]] ^ cast5S[4][x[8]]
	k[21] = cast5S[4][x[1]] ^ cast5S[5][x[0]] ^ cast5S[6][x[14]] ^ cast5S[7][x[15]] ^ cast5S[5][x[13]]
	k[22] = cast5S[4][x[7]] ^ cast5S[5][x[6]] ^ cast5S[6][x[8]] ^ cast5S[7][x[9]] ^ cast5S[6][x[3]]
	k[23] = cast5S[4][x[5]] ^ cast5S[5][x[4]] ^ cast5S[6][x[10]] ^ cast5S[7][x[11]] ^ cast5S[7][x[7]]
	putWord(&z, 0, getWord(x, 0)^cast5S[4][x[13]]^cast5S[5][x[15]]^cast5S[6][x[12]]^cast5S[7][x[14]]^cast5S[6][x[8]])
	putWord(&z, 4, getWord(x, 8)^cast5S[4][z[0]]^cast5S[5][z[2]]^cast5S[6][z[1]]^cast5S[7][z[3]]^cast5S[7][x[10]])
	putWord(&z, 8, getWord(x, 12)^cast5S[4][z[7]]^cast5S[5][z[6]]^cast5S[6][z[5]]^cast5S[7][z[4]]^cast5S[4][x[9]])
	putWord(&z, 12, getWord(x, 4)^cast5S[4][z[10]]^cast5S[5][z[9]]^cast5S[6][z[11]]^cast5S[7][z[8]]^cast5S[5][x[11]])
	k[24] = cast5S[4][z[3]] ^ cast5S[5][z[2]] ^ cast5S[6][z[12]] ^ cast5S[7][z[13]] ^ cast5S[4][z[9]]
	k[25] = cast5S[4][z[1]] ^ cast5S[5][z[0]] ^ cast5S[6][z[14]] ^ cast5S[7][z[15]] ^ cast5S[5][z[12]]
	k[26] = cast5S[4][z[7]] ^ cast5S[5][z[6]] ^ cast5S[6][z[8]] ^ cast5S[7][z[9]] ^ cast5S[6][z[2]]
	k[27] = cast5S[4][z[5]] ^ cast5S[5][z[4]] ^ cast5S[6][z[10]] ^ cast5S[7][z[11]] ^ cast5S[7][z[6]]
	putWord(x, 0, getWord(&z, 8)^cast5S[4][z[5]]^cast5S[5][z[7]]^cast5S[6][z[4]]^cast5S[7][z[6]]^cast5S[6][z[0]])
	putWord(x, 4, getWord(&z, 0)^cast5S[4][x[0]]^cast5S[5][x[2]]^cast5S[6][x[1]]^cast5S[7][x[3]]^cast5S[7][z[2]])
	putWord(x, 8, getWord(&z, 4)^cast5S[4][x[7]]^cast5S[5][x[6]]^cast5S[6][x[5]]^cast5S[7][x[4]]^cast5S[4][z[1]])
	putWord(x, 12, getWord(&z, 12)^cast5S[4][x[10]]^cast5S[5][x[9]]^cast5S[6][x[11]]^cast5S[7][x[8]]^cast5S[5][z[3]])
	k[28] = cast5S[4][x[8]] ^ cast5S[5][x[9]] ^ cast5S[6][x[7]] ^ cast5S[7][x[6]] ^ cast5S[4][x[3]]
	k[29] = cast5S[4][x[10]] ^ cast5S[5][x[11]] ^ cast5S[6][x[5]] ^ cast5S[7][x[4]] ^ cast5S[5][x[7]]
	k[30] = cast5S[4][x[12]] ^ cast5S[5][x[13]] ^ cast5S[6][x[3]] ^ cast5S[7][x[2]] ^ cast5S[6][x[8]]
	k[31] = cast5S[4][x[14]] ^ cast5S[5][x[15]] ^ cast5S[6][x[1]] ^ cast5S[7][x[0]] ^ cast5S[7][x[13]]
	clear(z[:])
}
