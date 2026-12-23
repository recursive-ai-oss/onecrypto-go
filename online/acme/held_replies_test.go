package acme

import (
	"encoding/pem"
	"testing"

	"recursiveai.org/go/onecrypto"
)

func TestObtainRefusesForeignContent(t *testing.T) {
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})
	checkRefusals(t, map[string]badAuthority{
		"private key in chain": {&authority{chain: func(l []byte) []byte { return append(l, keyBlock...) }}, onecrypto.ErrFormat},
		"another name":         {&authority{names: []string{"b.test"}}, onecrypto.ErrTampered},
		"an extra name":        {&authority{names: []string{"a.test", "b.test"}}, onecrypto.ErrTampered},
		"http URL":             {&authority{certURL: "http://ca.test/cert"}, onecrypto.ErrFormat},
		"http directory":       {&authority{dir: `{"newNonce":"http://ca.test/n","newAccount":"https://ca.test/a","newOrder":"https://ca.test/o"}`}, onecrypto.ErrFormat},
	})
}
