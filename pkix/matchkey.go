package pkix

import (
	"strconv"
	"strings"
)

// MatchKey returns a string that is equal for two names exactly when
// [Name.Match] holds for them, for indexing certificates by name. It is not for
// display.
func (n Name) MatchKey() string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(n.RDNs)))
	for _, r := range n.RDNs {
		b.WriteByte('[')
		for _, a := range keysOf(r) {
			// Lengths keep the parts apart, whatever they contain.
			b.WriteString(a.oid)
			b.WriteByte(':')
			b.WriteString(strconv.Itoa(len(a.value)))
			b.WriteByte(':')
			b.WriteString(a.value)
		}
		b.WriteByte(']')
	}
	return b.String()
}
