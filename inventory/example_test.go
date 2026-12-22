package inventory_test

import (
	"context"
	"fmt"
	"os"
	"testing/fstest"
	"time"

	"recursiveai.org/go/onecrypto/inventory"
	"recursiveai.org/go/onecrypto/policy"
)

const sshKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea user@example\n"

func ExampleScanFS() {
	files := fstest.MapFS{"keys/authorized_keys": {Data: []byte(sshKey)}}
	report, err := inventory.ScanFS(context.Background(), files, &inventory.Options{Time: time.Unix(1_800_000_000, 0)})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, f := range report.Findings {
		fmt.Println(f.Location, f.Severity, f.Reason, f.Verb)
	}
	// Output: keys/authorized_keys info quantum-vulnerable rotate
}

func ExampleScan() {
	_, err := inventory.Scan(context.Background(), nil, "testdata-that-is-not-there")
	fmt.Println(err)
	// Output: <nil>
}

func ExampleScanBytes() {
	report, _ := inventory.ScanBytes(context.Background(), "id.pub", []byte(sshKey), nil)
	fmt.Println(report.Assets[0].Kind, report.Assets[0].Algorithms[0].Name, report.Assets[0].Algorithms[0].Class)
	// Output: public-key Ed25519 quantum-vulnerable
}

// An asset that no file holds, such as a server's key exchange, can be added.
func ExampleReport_Add() {
	report := &inventory.Report{Time: time.Unix(1_800_000_000, 0)}
	report.Add(inventory.Asset{Kind: inventory.Endpoint, Location: "example.org:443", Usage: inventory.Web,
		Algorithms: []inventory.AlgorithmUse{{AlgorithmInfo: policy.AlgorithmInfo{Name: "X25519", Role: policy.RoleKeyEstablishment}}}})
	fmt.Println(report.Findings[0].Reason, report.Findings[0].Verb)
	// Output: harvest-now-decrypt-later reconfigure
}

func ExampleReport_WriteMarkdown() {
	report := &inventory.Report{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	_ = report.WriteMarkdown(os.Stdout)
	// Output:
	// # Cryptographic inventory
	//
	// Reference time 2026-01-01T00:00:00Z: 0 assets, 0 findings, 0 items not read.
}
