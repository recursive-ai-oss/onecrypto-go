package inventory_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"recursiveai.org/go/onecrypto/inventory"
)

// A fix is a dry run until Apply is set.
func ExampleFix() {
	dir, err := os.MkdirTemp("", "fix")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	_, key := certificate(nil, "example")
	path := filepath.Join(dir, "server.key")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return
	}
	result, err := inventory.Fix(context.Background(), inventory.Request{Verb: inventory.Reissue, Path: path, Target: "ml-dsa-65"})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, f := range result.Files {
		fmt.Println("would write", filepath.Base(f))
	}
	// Output: would write server.pq.key
}

// Findings of a scan can be fixed together; each is refused or done by itself.
func ExampleFixAll() {
	findings := []inventory.Finding{{Verb: inventory.Rotate, Location: "no-such-file"}}
	for _, o := range inventory.FixAll(context.Background(), findings, inventory.Request{}) {
		fmt.Println(o.Finding.Location, o.Err != nil)
	}
	// Output: no-such-file true
}
