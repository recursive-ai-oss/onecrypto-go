// The code of the README lives here too, so that it is built and run.
// TestReadmeQuotesThisFile fails when the two differ.
package docs_test

import (
	"fmt"
	"log"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
)

func Example_readme() {
	alice, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Alice <alice@example.com>"}})
	if err != nil {
		log.Fatal(err)
	}
	public, err := alice.WithoutSecrets() // the half that others get
	if err != nil {
		log.Fatal(err)
	}
	message, err := openpgp.EncryptBytes([]byte("hello"), openpgp.Keyring{public}, nil)
	if err != nil {
		log.Fatal(err)
	}
	plain, _, err := openpgp.DecryptBytes(message, openpgp.Keyring{alice}, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(plain)) // hello
	// Output: hello
}

func TestReadmeQuotesThisFile(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	_, block, found := strings.Cut(read("../README.md"), "```go\n")
	block, _, closed := strings.Cut(block, "```")
	if !found || !closed {
		t.Fatal("no Go block in the README")
	}
	// The example indents what the README does not.
	var code strings.Builder
	for line := range strings.Lines(block) {
		if line != "\n" {
			code.WriteByte('\t')
		}
		code.WriteString(line)
	}
	if !strings.Contains(read("readme_test.go"), "func Example_readme() {\n"+code.String()+"\t// Output:") {
		t.Error("the Go block of the README differs from Example_readme")
	}
}
