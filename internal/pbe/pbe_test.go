package pbe

import "testing"

// The padding of RFC 8018 6.1.1: n bytes of value n, n from 1 to the block
// size.
func TestUnpad(t *testing.T) {
	for _, c := range []struct {
		block []byte
		n, ok int
	}{
		{[]byte{1, 2, 3, 4, 5, 6, 7, 1}, 7, 1},
		{[]byte{1, 2, 3, 4, 5, 3, 3, 3}, 5, 1},
		{[]byte{8, 8, 8, 8, 8, 8, 8, 8}, 0, 1},
		{[]byte{1, 2, 3, 4, 5, 6, 7, 0}, 8, 0},
		{[]byte{9, 9, 9, 9, 9, 9, 9, 9}, 8, 0},
		{[]byte{1, 2, 3, 4, 5, 2, 3, 3}, 8, 0},
	} {
		if n, ok := unpad(c.block, 8); n != c.n || ok != c.ok {
			t.Errorf("%v: %d %d", c.block, n, ok)
		}
	}
}
