package packet_test

import (
	"bytes"
	"fmt"
	"io"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func ExampleParse() {
	data := []byte{0xcd, 0x05, 'A', 'l', 'i', 'c', 'e'}
	packets, err := packet.Parse(data, policy.Limits{})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, p := range packets {
		if id, ok := p.Packet.(*packet.UserID); ok {
			fmt.Printf("user ID %s\n", id.ID)
		}
	}
	again, _ := packet.Append(nil, packets[0])
	fmt.Println(bytes.Equal(again, data))
	// Output:
	// user ID Alice
	// true
}

func ExampleReader() {
	r := packet.NewReader(bytes.NewReader([]byte{0xcb, 0x08, 'b', 0, 0, 0, 0, 0, 'h', 'i'}))
	_, body, err := r.Next()
	if err != nil {
		fmt.Println(err)
		return
	}
	if _, err := packet.ReadLiteralHeader(body); err != nil {
		fmt.Println(err)
		return
	}
	data, _ := io.ReadAll(body)
	fmt.Printf("%s\n", data)
	// Output: hi
}

func ExampleNewArmorWriter() {
	var b bytes.Buffer
	w, err := packet.NewArmorWriter(&b, packet.ArmorMessage, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	io.WriteString(w, "hello")
	w.Close()
	fmt.Print(b.String())
	a, _ := packet.DecodeArmor(b.Bytes(), nil)
	fmt.Printf("%s\n", a.Data)
	// Output:
	// -----BEGIN PGP MESSAGE-----
	//
	// aGVsbG8=
	// -----END PGP MESSAGE-----
	// hello
}
