package bench

import (
	"testing"

	xargon2 "golang.org/x/crypto/argon2"
	xscrypt "golang.org/x/crypto/scrypt"

	"recursiveai.org/go/onecrypto/argon2"
	"recursiveai.org/go/onecrypto/scrypt"
)

var argonCases = []struct {
	name   string
	passes uint32
	memory uint32
	lanes  uint32
}{
	// The two recommended settings of RFC 9106 4 and a small one.
	{"id-t3-64MiB-p4", 3, 64 << 10, 4},
	{"id-t1-2GiB-p4", 1, 2 << 20, 4},
	{"id-t2-19MiB-p1", 2, 19 << 10, 1},
}

func TestArgon2(t *testing.T) {
	password, salt := data(16), data(16)
	for _, c := range argonCases {
		got, err := argon2.Key(password, salt, argon2.Params{Passes: c.passes, Memory: c.memory, Lanes: c.lanes}, 32)
		ok(t, c.name, err)
		same(t, c.name, got, xargon2.IDKey(password, salt, c.passes, c.memory, uint8(c.lanes), 32))
	}
}

func BenchmarkArgon2(b *testing.B) {
	password, salt := data(16), data(16)
	for _, c := range argonCases {
		p := argon2.Params{Passes: c.passes, Memory: c.memory, Lanes: c.lanes}
		versus(b, c.name, 0,
			side{ours, func() error { _, err := argon2.Key(password, salt, p, 32); return err }},
			side{"xcrypto", func() error { xargon2.IDKey(password, salt, c.passes, c.memory, uint8(c.lanes), 32); return nil }},
		)
	}
}

var scryptCases = []scrypt.Params{{N: 1 << 15, R: 8, P: 1}, {N: 1 << 17, R: 8, P: 1}}

func TestScrypt(t *testing.T) {
	password, salt := data(16), data(16)
	for _, p := range scryptCases {
		got, err := scrypt.Key(password, salt, p, 32)
		ok(t, "scrypt", err)
		want, err := xscrypt.Key(password, salt, p.N, p.R, p.P, 32)
		ok(t, "x/crypto scrypt", err)
		same(t, "scrypt", got, want)
	}
}

func BenchmarkScrypt(b *testing.B) {
	password, salt := data(16), data(16)
	for _, p := range scryptCases {
		versus(b, "N"+itoa(p.N)+"-r8-p1", 0,
			side{ours, func() error { _, err := scrypt.Key(password, salt, p, 32); return err }},
			side{"xcrypto", func() error { _, err := xscrypt.Key(password, salt, p.N, p.R, p.P, 32); return err }},
		)
	}
}
