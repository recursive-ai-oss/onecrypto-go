package sigstore_test

import (
	"fmt"
	"log"
	"os"

	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sigstore"
)

func readFile(name string) []byte {
	b, err := os.ReadFile(name)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func ExampleVerify() {
	root, err := sigstore.ParseTrustedRoot(readFile("testdata/public-good.json"), policy.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	report, err := sigstore.Verify(readFile("testdata/happy-path-v0.3/bundle.sigstore.json"),
		readFile("testdata/a.txt"), root, sigstore.Identity{
			Subject: "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/" +
				".github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main",
			Issuer: "https://token.actions.githubusercontent.com",
		})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(report.Issuer)
	fmt.Println(report.Time.UTC().Format("2006-01-02 15:04:05"))
	// Output:
	// https://token.actions.githubusercontent.com
	// 2024-03-19 17:26:26
}

func ExampleBundle_Verify() {
	bundle, err := sigstore.ParseBundle(readFile("testdata/happy-path-v0.3/bundle.sigstore.json"), policy.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	root, err := sigstore.ParseTrustedRoot(readFile("testdata/public-good.json"), policy.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	file, err := os.Open("testdata/a.txt")
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()
	// AllowAnyIdentity leaves the decision about the signer to the caller.
	report, err := bundle.Verify(sigstore.ArtifactReader(file),
		&sigstore.VerifyOptions{Root: root, AllowAnyIdentity: true})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(report.IdentityChecked, report.Result(sigstore.CheckIdentity).Status)
	fmt.Println(report.Result(sigstore.CheckLog).Status)
	// Output:
	// false not-checked
	// passed
}
