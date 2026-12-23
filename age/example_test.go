package age_test

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"recursiveai.org/go/onecrypto/age"
)

func Example() {
	id, err := age.GenerateIdentity()
	if err != nil {
		log.Fatal(err)
	}
	sealed, err := age.EncryptBytes([]byte("attack at dawn"), []age.Recipient{id.Recipient()}, nil)
	if err != nil {
		log.Fatal(err)
	}
	data, err := age.DecryptBytes(sealed, id)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n", data)
	// Output: attack at dawn
}

func ExampleDecrypt() {
	id, err := age.GenerateIdentity()
	if err != nil {
		log.Fatal(err)
	}
	var sealed, opened bytes.Buffer
	if err := age.Encrypt(&sealed, strings.NewReader("attack at dawn"), []age.Recipient{id.Recipient()}, nil); err != nil {
		log.Fatal(err)
	}
	// The output is good only if the error is nil.
	if err := age.Decrypt(&opened, &sealed, id); err != nil {
		log.Fatal(err)
	}
	fmt.Println(opened.String())
	// Output: attack at dawn
}

func ExampleEncrypt() {
	passphrase := &age.Passphrase{Secret: []byte("correct horse"), WorkFactor: 10}
	var file bytes.Buffer
	err := age.Encrypt(&file, strings.NewReader("streamed"), []age.Recipient{passphrase}, &age.EncryptOptions{Armor: true})
	fmt.Println(err, strings.HasPrefix(file.String(), "-----BEGIN AGE ENCRYPTED FILE-----"))
	// Output: <nil> true
}

func ExampleNewWriter() {
	passphrase := &age.Passphrase{Secret: []byte("correct horse"), WorkFactor: 10}
	var file bytes.Buffer
	w, err := age.NewWriter(&file, []age.Recipient{passphrase}, &age.EncryptOptions{Armor: true})
	if err != nil {
		log.Fatal(err)
	}
	if _, err := io.WriteString(w, "streamed\n"); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}
	r, err := age.NewReader(&file, passphrase)
	if err != nil {
		log.Fatal(err)
	}
	// An error here means that what was copied must be thrown away.
	if _, err := io.Copy(os.Stdout, r); err != nil {
		log.Fatal(err)
	}
	// Output: streamed
}
