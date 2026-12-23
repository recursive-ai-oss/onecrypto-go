package pkix

import "strconv"

// MatchKey returns a string that is equal for two names exactly when
// [Name.Match] holds for them, for indexing certificates by name. It is not for
// display.
func (n Name) MatchKey() string {
	var room [256]byte
	var valueRoom [130]byte // a length of one octet, and the kind
	b := strconv.AppendInt(room[:0], int64(len(n.RDNs)), 10)
	for _, r := range n.RDNs {
		b = append(b, '[')
		plain := false
		if len(r) == 1 {
			var value []byte
			if value, plain = appendPlainKey(valueRoom[:0], r[0].Value); plain {
				for i, arc := range r[0].Type {
					if i > 0 {
						b = append(b, '.')
					}
					b = strconv.AppendInt(b, int64(arc), 10)
				}
				b = appendPart(b, value)
			}
		}
		if !plain {
			for _, a := range keysOf(r) {
				b = appendPart(append(b, a.oid...), []byte(a.value))
			}
		}
		b = append(b, ']')
	}
	return string(b)
}

// appendPart appends a value after its type. Lengths keep the parts apart,
// whatever they contain.
func appendPart(b, value []byte) []byte {
	b = append(b, ':')
	b = strconv.AppendInt(b, int64(len(value)), 10)
	b = append(b, ':')
	return append(b, value...)
}
