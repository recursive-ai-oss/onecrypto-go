// Package spkid tells whether two SubjectPublicKeyInfo values hold one key.
package spkid

import (
	"encoding/asn1"

	"recursiveai.org/go/onecrypto/pkix"
)

var oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}

// Of returns a value equal for two encodings of one public key. It goes by the
// key itself, so that an RSA key matches under rsaEncryption and under
// RSASSA-PSS. An elliptic curve point also counts its curve, and matches in
// either point form (SEC 1 2.3.3).
func Of(k pkix.PublicKeyInfo) string {
	if !k.Algorithm.Algorithm.Equal(oidECPublicKey) {
		return "k" + string(k.PublicKey)
	}
	point := k.PublicKey
	if len(point)%2 == 1 && len(point) > 1 && point[0] == 4 {
		size := len(point) / 2
		point = append([]byte{2 | point[len(point)-1]&1}, point[1:1+size]...)
	}
	return "e" + string(k.Algorithm.Parameters) + string(point)
}
