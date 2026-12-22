package lms_test

import (
	"fmt"
	"os"
	"path/filepath"

	"recursiveai.org/go/onecrypto/lms"
)

func Example() {
	dir, err := os.MkdirTemp("", "lms")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)

	// The state file is created once, with the key, and kept as long as it.
	store, err := lms.CreateFileStore(filepath.Join(dir, "key.state"))
	if err != nil {
		panic(err)
	}
	params := lms.Params{Type: lms.SHA256_M32_H5, OTS: lms.SHA256_N32_W8}
	key, err := lms.GenerateKey(nil, params, store)
	if err != nil {
		panic(err)
	}
	signature, err := key.Sign(nil, []byte("firmware"), nil)
	if err != nil {
		panic(err)
	}
	left, err := key.Remaining()
	if err != nil {
		panic(err)
	}
	fmt.Println(lms.Verify(key.PublicKey(), []byte("firmware"), signature), left)
	// Output: <nil> 31
}
