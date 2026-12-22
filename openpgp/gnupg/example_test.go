package gnupg_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/policy"
)

func load(name string) []byte {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		panic(err)
	}
	return b
}

func certificates(name string) openpgp.Keyring {
	r, err := openpgp.ParseCertificates(load(name), policy.Limits{})
	if err != nil {
		panic(err)
	}
	return r
}

func ExampleParseKeybox() {
	box, err := gnupg.ParseKeybox(load("pubring.kbx"), gnupg.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Println(len(box.Blobs), box.Blobs[0].Names[0])
	// Output: 8 rsa <rsa@example.org>
}

func ExampleNewKeybox() {
	box := gnupg.NewKeybox(time.Now())
	if err := box.Add(certificates("plain.pub")[0]); err != nil {
		panic(err)
	}
	var file bytes.Buffer
	_, err := box.WriteTo(&file)
	fmt.Println(len(box.Blobs), err)
	// Output: 1 <nil>
}

func ExampleParseKeyring() {
	k, err := gnupg.ParseKeyring(load("pubring.gpg"), gnupg.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Println(len(k.Certificates), k.RingTrust.KeySources > 0)
	// Output: 7 true
}

func ExampleOpenHomeDir() {
	home, err := gnupg.OpenHomeDir("testdata", gnupg.Limits{})
	if err != nil {
		panic(err)
	}
	cert := certificates("plain.pub")[0]
	file := home.KeyFile(cert.Primary.Public)
	secret, err := file.Unlock(nil) // this key has no passphrase
	if err != nil {
		panic(err)
	}
	with, err := file.Attach(cert, secret)
	if err != nil {
		panic(err)
	}
	signature, content := new(bytes.Buffer), []byte("hello")
	err = openpgp.SignDetached(signature, bytes.NewReader(content), []openpgp.Signer{{Certificate: with}}, nil)
	fmt.Println(file.Protection, err)
	// Output: none <nil>
}

func ExampleParseOwnerTrust() {
	entries, err := gnupg.ParseOwnerTrust([]byte("F137D38AB08559EF65907356BA63FEFB30A8F792:6:\n"), gnupg.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Printf("%d %s", entries[0].Value, gnupg.FormatOwnerTrust(entries))
	// Output: 6 F137D38AB08559EF65907356BA63FEFB30A8F792:6:
}

func ExampleParseTrustDB() {
	db, err := gnupg.ParseTrustDB(load("trustdb.gpg"), gnupg.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Println(db.Version, db.Options.Marginals, db.Options.Completes, len(db.OwnerTrust))
	// Output: 3 3 1 7
}

func ExampleNetwork_Authenticate() {
	certs := certificates("shared-edge.pgp")
	network, err := gnupg.NewNetwork(certs, &gnupg.NetworkOptions{Time: time.Unix(1735689600, 0)})
	if err != nil {
		panic(err)
	}
	root, target := certs[0].Fingerprint(), certs[len(certs)-1].Fingerprint()
	for _, c := range certs {
		if c.UserIDs[0].ID == "e <e@example.org>" {
			target = c.Fingerprint()
		}
	}
	r, err := network.Authenticate([][]byte{root}, target, "e <e@example.org>", 0)
	fmt.Println(r.Authenticated, r.Amount, err)
	// Output: false 60 <nil>
}

func ExampleNetwork_Classic() {
	certs := certificates("shared-edge.pgp")
	network, err := gnupg.NewNetwork(certs, &gnupg.NetworkOptions{Time: time.Unix(1735689600, 0)})
	if err != nil {
		panic(err)
	}
	root := string(certs[0].Fingerprint())
	validity, err := network.Classic(map[string]gnupg.OwnerTrust{root: gnupg.TrustUltimate}, nil)
	fmt.Println(validity[root][certs[0].UserIDs[0].ID], err)
	// Output: ultimate <nil>
}

func ExampleCheckUserID() {
	r, err := gnupg.CheckUserID(certificates("uid-certified.pub")[0], "Subject <subject@example.org>",
		certificates("uid-ca.pub"), &gnupg.UserIDOptions{Time: time.Unix(1735689600, 0)})
	fmt.Println(r.SelfSigned, r.Certified, err)
	// Output: true true <nil>
}

func ExampleCertDir() {
	dir, err := os.MkdirTemp("", "certd")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	store := gnupg.NewCertDir(dir, gnupg.Limits{})
	name, err := store.Insert(context.Background(), certificates("merge-base.pub")[0])
	if err != nil {
		panic(err)
	}
	stored, err := store.Get(name)
	fmt.Println(name, len(stored.Data) > 0, err)
	// Output: 8765a0ef573daabaa629a56056e7d7feebcabc91 true <nil>
}

func ExampleCompileRegexp() {
	re, err := gnupg.CompileRegexp(`<[^>]+[@.]example\.org>$`, 0)
	if err != nil {
		panic(err)
	}
	fmt.Println(re.MatchString("A <a@example.org>"), re.MatchString("A <a@example.net>"))
	// Output: true false
}

func ExampleMerge() {
	merged, changed, err := gnupg.Merge(certificates("merge-base.pub")[0], certificates("merge-uid.pub")[0])
	if err != nil {
		panic(err)
	}
	fmt.Println(changed, len(merged.UserIDs) > 1)
	// Output: true true
}

func ExampleOpenHome() {
	home, err := gnupg.OpenHome(os.DirFS("testdata"), gnupg.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Println(home.KeyFile(certificates("plain.pub")[0].Primary.Public) != nil)
	// Output: true
}

func ExampleParseKeyFile() {
	b, err := os.ReadFile("testdata/cbc.key")
	if err != nil {
		panic(err)
	}
	file, err := gnupg.ParseKeyFile(b, gnupg.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Println(file.Protection)
	// Output: sha1-aes-cbc
}
