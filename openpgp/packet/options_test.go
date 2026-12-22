package packet_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func TestArmorOptions(t *testing.T) {
	const block = "-----BEGIN PGP MESSAGE-----\nComment: a\nComment: b\n\nAAEC\n-----END PGP MESSAGE-----\n"
	if _, err := packet.DecodeArmor([]byte(block), &packet.ArmorOptions{MaxSize: int64(len(block))}); err != nil {
		t.Fatal(err)
	}
	for _, o := range []packet.ArmorOptions{{MaxSize: int64(len(block)) - 1}, {MaxHeaders: 1}, {MaxLineLength: 12}} {
		if _, err := packet.DecodeArmor([]byte(block), &o); !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", o, err)
		}
	}
	other := bytes.ReplaceAll([]byte(block), []byte("MESSAGE"), []byte("ARMORED FILE"))
	if _, err := packet.DecodeArmor(other, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error(err)
	}
	if a, err := packet.DecodeArmor(other, &packet.ArmorOptions{UnknownTypes: true}); err != nil || a.Type != "PGP ARMORED FILE" {
		t.Error(err)
	}
}

func TestReadPacket(t *testing.T) {
	// Two user ID packets of three octets each.
	data := []byte{0xcd, 3, 'a', 'b', 'c', 0xcd, 3, 'd', 'e', 'f'}
	r := packet.NewReader(bytes.NewReader(data))
	for range 2 {
		if _, err := r.ReadPacket(policy.Limits{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.ReadPacket(policy.Limits{}); err != io.EOF {
		t.Fatal(err)
	}
	for _, l := range []policy.Limits{{MaxPackets: 1}, {MaxPacketSize: 2}} {
		r := packet.NewReader(bytes.NewReader(data))
		var err error
		for err == nil {
			_, err = r.ReadPacket(l)
		}
		if !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", l, err)
		}
	}
	if _, err := packet.NewReader(bytes.NewReader(data[:4])).ReadPacket(policy.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error(err)
	}
}

func FuzzReadPacket(f *testing.F) {
	f.Add([]byte{0xcd, 3, 'a', 'b', 'c'})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := packet.NewReader(bytes.NewReader(data))
		l := policy.Limits{MaxPackets: 32, MaxPacketSize: 1 << 16, MaxContentSize: 1 << 16}
		for {
			if _, err := r.ReadPacket(l); err != nil {
				return
			}
		}
	})
}

func ExampleReader_ReadPacket() {
	r := packet.NewReader(bytes.NewReader([]byte{0xcd, 5, 'a', 'l', 'i', 'c', 'e'}))
	for {
		p, err := r.ReadPacket(policy.Limits{})
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(err)
		}
		if id, ok := p.Packet.(*packet.UserID); ok {
			fmt.Printf("%s\n", id.ID)
		}
	}
	// Output: alice
}
